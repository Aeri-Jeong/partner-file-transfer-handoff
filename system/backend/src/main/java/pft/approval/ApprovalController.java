package pft.approval;

import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import pft.Props;
import pft.common.Audit;
import pft.common.Deny;
import pft.common.Seal;
import pft.common.Seal.*;

import java.security.PrivateKey;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 결재 시스템의 대역. 운영에서는 사내 결재 시스템이 이 역할을 한다.
 *
 * 핵심은 결재 도장을 사무실이 아닌 별도의 열쇠로 찍는다는 점이다. 결재자의 세션을 직접 확인하므로,
 * 사무실이 뚫려도 승인된 것처럼 꾸밀 수 없다.
 */
@RestController
@ConditionalOnProperty(name = "pft.role", havingValue = "approval")
public class ApprovalController {
    private final PrivateKey key;
    private final Keyring keys;
    private final Audit audit;

    public ApprovalController(Props p) {
        key = p.privateKey();
        keys = p.keyring();
        audit = p.audit();
    }

    @PostMapping("/decide")
    public Map<String, Object> decide(@RequestBody JsonNode q) {
        Session s = Seal.verify(keys.idp(), Kind.session, q.path("session").asText(), Session.class);
        ExportReq req;
        try {
            req = Seal.verify(keys.core(), Kind.exportreq, q.path("request").asText(), ExportReq.class);
        } catch (SealException e) {
            throw new Deny(400, "결재 요청이 올바르지 않음");
        }
        String why = null;
        if (!"employee".equals(s.utype()) || !"internal".equals(s.zone())) why = "결재는 사내망의 임직원만 할 수 있음";
        else if (!s.sub().equals(req.approver())) why = "이 건의 결재자로 지정되지 않음";
        else if (s.sub().equals(req.requester())) why = "본인이 신청한 건은 본인이 결재할 수 없음";
        if (why != null) {
            audit.tryLog(s, "결재", req.exportId(), "차단", why);
            throw new Deny(403, why);
        }
        boolean approve = q.path("approve").asBoolean(false);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("approved", approve);
        if (approve) {
            out.put("stamp", Seal.sign(key, Kind.approval, new ApprovalStamp(req.exportId(), req.versionId(), req.sha256(), req.tenant(),
                    req.requester(), s.sub(), req.recipients(), req.expiresAt(), req.maxDownloads(), Seal.now())));
        }
        // 기록을 남기지 못하면 도장도 나가지 않는다.
        audit.log(s, "결재", req.exportId(), "성공", (approve ? "승인" : "반려") + ": " + q.path("comment").asText(""));
        return out;
    }
}
