package pft.common;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.*;

/**
 * 서비스 사이를 오가는 서명된 증서(세션, 허가서, 도장)를 만들고 검증한다.
 *
 * 각 증서는 서로 다른 열쇠로 서명된다. 한 서비스가 뚫려도 다른 서비스의 증서는 위조할 수 없다.
 *   세션(session)   - 로그인 시 IdP(로비)가 서명. "이 사람이 누구인가"
 *   허가서(grant)   - 사무실(core)이 서명. "이 사람이 이 파일에 이 행위를 해도 된다"
 *   검사 도장(scan) - 검사실이 서명. "이 내용(sha256)은 검사를 통과/실패했다"
 *   결재 도장       - 결재 시스템이 서명. "이 반출 건을 승인했다"
 *   DRM 도장        - DRM 처리실이 서명. "이 반출본에 잠금을 걸었다"
 */
public final class Seal {
    private Seal() {}

    public enum Kind { session, grant, scan, exportreq, approval, drm }

    public static final ObjectMapper JSON = new ObjectMapper()
            .setPropertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private static final Base64.Encoder ENC = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DEC = Base64.getUrlDecoder();

    public static class SealException extends RuntimeException {
        public SealException(String msg) { super(msg); }
    }

    interface Expiring { long exp(); }

    /** 로그인한 사람의 신원. */
    public record Session(String sub, String name, String utype, String tenant, List<String> roles, String ip, String zone,
                          long iat0, long exp, String jti) implements Expiring {
        public boolean has(String role) { return roles != null && roles.contains(role); }
        public static Session anonymous(String ip) { return new Session("", "", "", "", List.of(), ip, "", 0, 0, ""); }
    }

    /** 특정 사람이 특정 버전에 특정 행위를 하도록 사무실이 내준 허가서. 사람의 세션 원문을 그대로 품는다. */
    public record Grant(String session, String action, String fileId, String versionId, String tenant, String sha256,
                        String exportId, long exp, String jti) implements Expiring {}

    public record ScanStamp(String versionId, String sha256, String result, String reason, String engine, String purpose,
                            String exportId, long at) {}

    /** 사무실이 결재 시스템에 올리는 반출 결재 요청. */
    public record ExportReq(String exportId, String versionId, String sha256, String tenant, String requester, String approver,
                            List<String> recipients, long expiresAt, int maxDownloads, long exp) implements Expiring {}

    public record ApprovalStamp(String exportId, String versionId, String sha256, String tenant, String requester, String approver,
                                List<String> recipients, long expiresAt, int maxDownloads, long at) {}

    public record DrmStamp(String exportId, String versionId, String srcSha256, String outSha256, String tenant,
                           List<String> recipients, long at) {}

    /** 반출구를 통과하는 데 필요한 도장 세 개. */
    public record Bundle(String scan, String approval, String drm) {}

    public record Verified(Session session, ScanStamp scan, ApprovalStamp approval, DrmStamp drm) {}

    public record GrantAndSession(Grant grant, Session session) {}

    public static long now() { return Instant.now().getEpochSecond(); }

    /** 종류가 서명 대상에 포함되므로 한 종류의 증서를 다른 종류로 바꿔 쓸 수 없다. */
    public static String sign(PrivateKey key, Kind kind, Object claims) {
        try {
            String body = ENC.encodeToString(JSON.writeValueAsBytes(claims));
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(key);
            s.update(("pft1." + kind + "." + body).getBytes(StandardCharsets.UTF_8));
            return kind + "." + body + "." + ENC.encodeToString(s.sign());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** 서명, 종류, 만료를 확인한다. */
    public static <T> T verify(PublicKey key, Kind kind, String token, Class<T> type) {
        try {
            String[] p = token == null ? new String[0] : token.split("\\.");
            if (p.length != 3 || !p[0].equals(kind.name())) throw new SealException("서명이 올바르지 않은 증서");
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(key);
            s.update(("pft1." + p[0] + "." + p[1]).getBytes(StandardCharsets.UTF_8));
            if (!s.verify(DEC.decode(p[2]))) throw new SealException("서명이 올바르지 않은 증서");
            T out = JSON.readValue(DEC.decode(p[1]), type);
            if (out instanceof Expiring e && (e.exp() == 0 || now() > e.exp())) throw new SealException("만료된 증서");
            return out;
        } catch (SealException e) {
            throw e;
        } catch (Exception e) {
            throw new SealException("서명이 올바르지 않은 증서");
        }
    }

    /** 검증에 쓰는 공개키 묶음. 개인키는 각 서비스만 따로 갖는다. */
    public record Keyring(PublicKey idp, PublicKey core, PublicKey scan, PublicKey approval, PublicKey drm) {

        /** 허가서와 그 안의 세션을 각각의 열쇠로 확인한다. */
        public GrantAndSession verifyGrant(String token) {
            Grant g = verify(core, Kind.grant, token, Grant.class);
            return new GrantAndSession(g, verify(idp, Kind.session, g.session(), Session.class));
        }

        /**
         * 반출의 불변식. 반출구와 금고와 열쇠 보관소가 각자 독립적으로 호출한다.
         * 사무실(core)의 서명은 여기에 하나도 쓰이지 않는다.
         */
        public Verified verifyBundle(String sessionToken, Bundle b) {
            Session s = verify(idp, Kind.session, sessionToken, Session.class);
            ScanStamp sc = verify(scan, Kind.scan, b.scan(), ScanStamp.class);
            ApprovalStamp a = verify(approval, Kind.approval, b.approval(), ApprovalStamp.class);
            DrmStamp d = verify(drm, Kind.drm, b.drm(), DrmStamp.class);
            String why = null;
            if (blank(a.exportId()) || blank(a.sha256()) || blank(a.tenant())) why = "결재 도장에 필수 항목이 없음";
            else if (!"pass".equals(sc.result()) || !"export".equals(sc.purpose())) why = "반출용 검사를 통과하지 않음";
            else if (!a.exportId().equals(sc.exportId()) || !a.exportId().equals(d.exportId())) why = "도장들의 반출 건 번호가 서로 다름";
            else if (!Objects.equals(a.versionId(), sc.versionId()) || !Objects.equals(a.versionId(), d.versionId())) why = "도장들의 파일 버전이 서로 다름";
            else if (!a.sha256().equals(sc.sha256()) || !a.sha256().equals(d.srcSha256())) why = "검사·결재·잠금 대상의 내용이 서로 다름";
            else if (!a.tenant().equals(d.tenant()) || !sameSet(a.recipients(), d.recipients())) why = "잠금 정책이 결재 내용과 다름";
            else if (Objects.equals(a.requester(), a.approver())) why = "본인 신청 건을 본인이 결재함";
            else if (now() > a.expiresAt()) why = "반출 유효기간 만료";
            else if (!"partner".equals(s.utype()) || !a.tenant().equals(s.tenant())) why = "수신 협력사 소속이 아님";
            else if (a.recipients() == null || !a.recipients().contains(s.sub())) why = "지정된 수신자가 아님";
            if (why != null) throw new SealException(why);
            return new Verified(s, sc, a, d);
        }
    }

    private static boolean blank(String s) { return s == null || s.isEmpty(); }

    private static boolean sameSet(List<String> a, List<String> b) {
        return a != null && b != null && a.size() == b.size() && new HashSet<>(a).equals(new HashSet<>(b));
    }

    // ---- 열쇠 ----

    public static KeyPair newKey() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String encode(Key k) { return Base64.getEncoder().encodeToString(k.getEncoded()); }

    public static PrivateKey parsePrivate(String b64) {
        try {
            return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(b64.trim())));
        } catch (Exception e) {
            throw new IllegalArgumentException("개인키 형식 오류");
        }
    }

    public static PublicKey parsePublic(String b64) {
        try {
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64.trim())));
        } catch (Exception e) {
            throw new IllegalArgumentException("공개키 형식 오류");
        }
    }

    private static final SecureRandom RNG = new SecureRandom();

    public static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    /** 추측할 수 없는 식별자. */
    public static String newId(String prefix) { return prefix + HexFormat.of().formatHex(random(12)); }

    public static String sha256(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
