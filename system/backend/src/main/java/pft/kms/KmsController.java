package pft.kms;

import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import pft.Props;
import pft.common.*;
import pft.common.Seal.Grant;
import pft.common.Seal.Session;

import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * 열쇠 보관소. 협력사마다 다른 열쇠(KEK)로 파일 열쇠(DEK)를 감싼다.
 *
 * 이 구현은 개발·검증용 대역이다. 운영에서는 클러스터 밖 HSM/KMS 가 같은 규칙을 수행해야 한다.
 * 규칙의 핵심은 두 번째 자물쇠다:
 *   열쇠를 풀어 달라는 요청이 오면, 사무실의 허가서만 믿지 않고 IdP 가 서명한 세션을 직접 확인해
 *   "협력사 사용자는 자기 회사 열쇠만" 받게 한다.
 * 따라서 사무실의 권한 코드에 버그가 있어 B사 사용자에게 A사 파일 허가서가 나가더라도 열쇠는 나오지 않는다.
 */
@RestController
@ConditionalOnProperty(name = "pft.role", havingValue = "kms")
public class KmsController {
    private final byte[] master; // 운영에서는 HSM 안에만 존재
    private final Seal.Keyring keys;
    private final Audit audit;

    public KmsController(Props p) {
        master = Base64.getDecoder().decode(Props.must("kms-master", p.kmsMaster()));
        if (master.length != 32) throw new IllegalStateException("KMS 마스터 키는 32바이트");
        keys = p.keyring();
        audit = p.audit();
    }

    /** 협력사별 열쇠. 협력사 ID 가 다르면 전혀 다른 열쇠가 나온다. */
    private byte[] kek(String tenant) { return Crypto.hkdf(master, "pft-kek/" + tenant); }

    private byte[] open(String tenant, String id, String wrapped) {
        try {
            return Crypto.open(kek(tenant), Base64.getDecoder().decode(wrapped), tenant + "|" + id);
        } catch (Exception e) {
            throw new Deny(403, "이 협력사 열쇠로는 열리지 않는 파일");
        }
    }

    /** 두 번째 자물쇠의 규칙. */
    static String refuse(Grant g, Session s) {
        if (g.tenant() == null || g.tenant().isEmpty()) return "허가서에 협력사 구분이 없음";
        switch (s.utype() == null ? "" : s.utype()) {
            case "partner" -> {
                if (!g.tenant().equals(s.tenant())) return "다른 협력사의 열쇠는 내줄 수 없음";
                if (!"rbs".equals(s.zone())) return "협력사는 지정 장소에서만 파일을 열 수 있음";
                if (!List.of("store", "scan", "read", "download").contains(g.action())) return "협력사에게 허용되지 않는 행위";
            }
            case "employee" -> {
                if (!"internal".equals(s.zone())) return "임직원은 사내망에서만 파일을 열 수 있음";
            }
            default -> {
                return "알 수 없는 사용자 유형";
            }
        }
        if ("quarantine_read".equals(g.action()) && !s.has("auditor")) return "격리 파일은 보안감사만 열 수 있음";
        return null;
    }

    private Grant check(JsonNode q, String... allowed) {
        var gs = keys.verifyGrant(q.path("grant").asText());
        Grant g = gs.grant();
        String id = q.path("id").asText();
        String why = null;
        if (!List.of(allowed).contains(g.action())) why = "이 용도로는 쓸 수 없는 허가서";
        else {
            // 열쇠는 허가서가 가리키는 대상에만 묶인다.
            boolean ok = id.equals(g.versionId()) || ("drm".equals(g.action()) && id.equals(g.exportId()));
            if (id.isEmpty() || !ok) why = "허가서의 대상과 열쇠의 대상이 다름";
            else why = refuse(g, gs.session());
        }
        if (why != null) {
            audit.tryLog(gs.session(), "열쇠 요청", id, "차단", why);
            throw new Deny(403, why);
        }
        return g;
    }

    @PostMapping("/datakey")
    public Map<String, String> dataKey(@RequestBody JsonNode q) {
        Grant g = check(q, "store", "drm");
        String id = q.path("id").asText();
        byte[] dek = Seal.random(32);
        byte[] wrapped = Crypto.seal(kek(g.tenant()), dek, g.tenant() + "|" + id);
        return Map.of("dek", Base64.getEncoder().encodeToString(dek), "wrapped", Base64.getEncoder().encodeToString(wrapped));
    }

    @PostMapping("/unwrap")
    public Map<String, String> unwrap(@RequestBody JsonNode q) {
        Grant g = check(q, "scan", "read", "download", "drm", "quarantine_read");
        return Map.of("dek", Base64.getEncoder().encodeToString(open(g.tenant(), q.path("id").asText(), q.path("wrapped").asText())));
    }

    /** 반출본 열쇠를 푼다. 허가서가 아니라 도장 세 개와 수신자 세션을 본다. */
    @PostMapping("/unwrap-export")
    public Map<String, String> unwrapExport(@RequestBody JsonNode q) {
        Seal.Verified v;
        try {
            v = keys.verifyBundle(q.path("session").asText(), Seal.JSON.convertValue(q.path("bundle"), Seal.Bundle.class));
        } catch (Seal.SealException e) {
            audit.tryLog(Session.anonymous(""), "열쇠 요청", "", "차단", "반출 도장 검증 실패: " + e.getMessage());
            throw new Deny(403, "반출 도장 검증 실패: " + e.getMessage());
        }
        byte[] dek = open(v.approval().tenant(), v.approval().exportId(), q.path("wrapped").asText());
        return Map.of("dek", Base64.getEncoder().encodeToString(dek));
    }
}
