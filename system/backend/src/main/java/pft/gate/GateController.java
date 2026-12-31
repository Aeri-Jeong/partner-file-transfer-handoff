package pft.gate;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import pft.Props;
import pft.common.*;
import pft.common.Seal.*;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 반출구. 파일이 건물 밖으로 나가는 유일한 문.
 *
 * 반출구는 사무실에서 다운로드 횟수·회수 여부를 확인받지만, 그 답을 믿고 문을 열지는 않는다.
 * 도장 세 개(검사·결재·잠금)를 직접 검증하고, 금고도 같은 검증을 한 번 더 한다.
 */
@RestController
@ConditionalOnProperty(name = "pft.role", havingValue = "gate")
public class GateController {
    public static final String COOKIE = "pft_session";

    private final String coreUrl, vaultUrl;
    private final Keyring keys;
    private final Audit audit;
    private final boolean trustProxy;

    public GateController(Props p) {
        coreUrl = Props.must("core-url", p.coreUrl());
        vaultUrl = Props.must("vault-url", p.vaultUrl());
        keys = p.keyring();
        audit = p.audit();
        trustProxy = p.trustProxy();
    }

    public static String sessionToken(HttpServletRequest r) {
        if (r.getCookies() != null) for (Cookie c : r.getCookies()) if (COOKIE.equals(c.getName())) return c.getValue();
        String a = r.getHeader("Authorization");
        return a != null && a.startsWith("Bearer ") ? a.substring(7) : "";
    }

    @GetMapping("/exports/{id}/download")
    public ResponseEntity<byte[]> download(@PathVariable String id, HttpServletRequest r) {
        String token = sessionToken(r);
        Session s;
        try {
            s = Seal.verify(keys.idp(), Kind.session, token, Session.class);
        } catch (SealException e) {
            throw new Deny(401, "로그인이 필요함");
        }
        try {
            if (!s.ip().equals(Web.clientIp(r, trustProxy))) throw new Deny(401, "로그인한 위치와 다른 곳에서의 요청");
            // 1) 사무실: 회수·만료·횟수 확인과 차감
            JsonNode n = Http.postJson(coreUrl + "/internal/exports/" + id + "/consume", Map.of("session", token));
            Bundle b = Seal.JSON.convertValue(n, Bundle.class);
            // 2) 반출구: 도장 세 개를 직접 검증
            Verified v;
            try {
                v = keys.verifyBundle(token, b);
            } catch (SealException e) {
                throw new Deny(403, "반출 도장 검증 실패");
            }
            if (!id.equals(v.approval().exportId())) throw new Deny(403, "반출 도장 검증 실패");
            // 3) 금고: 같은 도장을 다시 검증한 뒤 반출본을 내준다
            Map<String, String> h = new LinkedHashMap<>();
            h.put("X-Session", token);
            h.put("X-Scan-Stamp", b.scan());
            h.put("X-Approval-Stamp", b.approval());
            h.put("X-DRM-Stamp", b.drm());
            Http.Resp resp = Http.send("GET", vaultUrl + "/outbox/" + id, h, null);
            if (resp.status() >= 300) throw new Deny(403, "금고가 반출을 거부");
            if (!Seal.sha256(resp.body()).equals(v.drm().outSha256())) throw new Deny(403, "잠금 처리된 반출본이 아님");
            // 기록을 남기지 못하면 내보내지 않는다.
            audit.log(s, "반출 다운로드", id, "성공", "sha256=" + v.drm().outSha256());
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .header("Content-Disposition", "attachment; filename=\"export-" + id + ".nasca\"")
                    .header("Cache-Control", "no-store").body(resp.body());
        } catch (Deny d) {
            if (d.status != 503) audit.tryLog(s, "반출 다운로드", id, "차단", d.getMessage());
            throw d.status >= 500 && d.status != 503 ? new Deny(502, "반출 상태를 확인할 수 없음") : d;
        }
    }
}
