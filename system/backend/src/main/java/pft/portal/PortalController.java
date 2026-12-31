package pft.portal;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ResponseCookie;
import org.springframework.web.bind.annotation.*;
import pft.Props;
import pft.common.*;
import pft.common.Seal.Kind;
import pft.common.Seal.Session;
import pft.gate.GateController;

import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 로비. 임직원과 협력사가 같은 주소로 들어와 본인 확인을 받는다.
 *
 * 로비에는 파일도 파일 열쇠도 없다. 하는 일은 셋뿐이다: 접속 위치 확인, 로그인,
 * 서명된 세션을 붙여 사무실로 요청을 넘기는 것.
 *
 * 운영에서는 임직원 로그인을 사내 SSO 로, 세션 서명을 IdP 로 바꾼다.
 */
@RestController
@ConditionalOnProperty(name = "pft.role", havingValue = "portal")
public class PortalController {
    static final Duration IDLE = Duration.ofMinutes(30);      // 입력이 없으면 로그아웃
    static final Duration MAX_SESSION = Duration.ofHours(8);  // 최초 로그인 후 최대 유지
    static final int MAX_FAILS = 5;                           // 연속 실패 시 잠금
    static final Duration LOCK = Duration.ofMinutes(15);
    static final int PBKDF_ITER = 210_000;
    static final long MAX_BODY = 70L << 20;
    private static final List<String> RELAY = List.of("Content-Type", "Content-Disposition", "Cache-Control", "X-Watermark", "X-Content-Type-Options");

    /** 개발용 계정 정보. hash 는 "salt$hash"(base64, PBKDF2-SHA256), totp 는 base32 비밀값. */
    public record Cred(String hash, String totp) {}

    private record Fail(int n, long until) {}

    private final Directory dir;
    private final Map<String, Cred> creds = new HashMap<>();
    private final PrivateKey key; // 세션 서명 열쇠(IdP 역할)
    private final PublicKey pub;
    private final String coreUrl, gateUrl;
    private final Audit audit;
    private final boolean trustProxy, secure, demo;
    private final Map<String, Fail> fails = new ConcurrentHashMap<>();

    public PortalController(Props p) throws IOException {
        dir = Directory.load(Props.must("directory-file", p.directoryFile()));
        JsonNode c = Seal.JSON.readTree(Files.readAllBytes(Path.of(Props.must("credentials-file", p.credentialsFile()))));
        c.fields().forEachRemaining(e -> creds.put(e.getKey(), new Cred(e.getValue().path("hash").asText(), e.getValue().path("totp").asText(""))));
        key = p.privateKey();
        pub = p.keyring().idp();
        coreUrl = Props.must("core-url", p.coreUrl());
        gateUrl = p.gateUrl() == null ? "" : p.gateUrl();
        audit = p.audit();
        trustProxy = p.trustProxy();
        secure = !p.insecureCookie();
        demo = p.demo();
    }

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody JsonNode q, HttpServletRequest r, HttpServletResponse w) { return login(q, r, w, false); }

    /** 사외에서 반출 파일을 받으려는 협력사용. 인그레스에서 반출 전용 주소에만 연결한다. */
    @PostMapping("/export-login")
    public Map<String, Object> exportLogin(@RequestBody JsonNode q, HttpServletRequest r, HttpServletResponse w) { return login(q, r, w, true); }

    private Map<String, Object> login(JsonNode q, HttpServletRequest r, HttpServletResponse w, boolean external) {
        String ip = Web.clientIp(r, trustProxy);
        String id = q.path("id").asText("");
        // 등록된 위치가 아니면 계정을 확인하기도 전에 막는다.
        if (!external && !dir.inInternal(ip) && !dir.inAnyRbs(ip)) throw blocked("", ip, "등록되지 않은 IP");
        Fail f = fails.get(id);
        if (f != null && System.currentTimeMillis() < f.until()) {
            audit.tryLog(who(id, ip), "로그인", "", "차단", "계정 잠금 중");
            throw new Deny(429, "로그인 실패가 반복되어 계정이 잠겼습니다");
        }
        Optional<Directory.User> u = dir.usable(id);
        Cred cred = creds.getOrDefault(id, new Cred("", ""));
        boolean okPw = checkPassword(cred.hash(), q.path("password").asText(""));
        boolean partner = u.map(x -> x.type().equals("partner")).orElse(false);
        boolean okOtp = !partner || (!cred.totp().isEmpty() && checkTotp(cred.totp(), q.path("otp").asText("")));
        if (u.isEmpty() || !okPw || !okOtp) {
            fails.merge(id, new Fail(1, 0), (a, b) -> a.n() + 1 >= MAX_FAILS
                    ? new Fail(0, System.currentTimeMillis() + LOCK.toMillis()) : new Fail(a.n() + 1, 0));
            audit.tryLog(who(id, ip), "로그인", "", "실패", "계정 또는 인증 정보 불일치");
            throw new Deny(401, "계정 또는 인증 정보가 올바르지 않습니다");
        }
        Directory.User user = u.get();
        String zone = null;
        if (!partner && !external && dir.inInternal(ip)) zone = "internal";
        else if (partner && external) zone = "external";
        else if (partner && dir.inRbs(user.partner(), ip)) zone = "rbs";
        if (zone == null) throw blocked(id, ip, "이 계정에 허용되지 않은 접속 경로");
        long now = Seal.now();
        Session s = new Session(user.id(), user.name(), user.type(), user.partner(), user.roles(), ip, zone, now, now + IDLE.toSeconds(), Seal.newId("s"));
        setCookie(w, Seal.sign(key, Kind.session, s), IDLE);
        fails.remove(id);
        audit.tryLog(s, "로그인", "", "성공", "");
        return view(s);
    }

    private static Map<String, Object> view(Session s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.sub());
        m.put("name", s.name());
        m.put("type", s.utype());
        m.put("partner", s.tenant());
        m.put("zone", s.zone());
        m.put("roles", s.roles());
        return m;
    }

    private static Session who(String id, String ip) { return new Session(id, "", "", "", List.of(), ip, "", 0, 0, ""); }

    private Deny blocked(String id, String ip, String why) {
        audit.tryLog(who(id, ip), "접속 차단", "", "차단", why);
        return new Deny(403, "접속이 허용되지 않은 위치입니다");
    }

    private void setCookie(HttpServletResponse w, String token, Duration ttl) {
        w.addHeader("Set-Cookie", ResponseCookie.from(GateController.COOKIE, token).path("/").httpOnly(true).secure(secure)
                .sameSite("Strict").maxAge(ttl).build().toString());
    }

    private record Checked(Session session, String token) {}

    private Checked session(HttpServletRequest r) {
        try {
            String token = ""; // 로비는 세션을 쿠키로만 받는다
            if (r.getCookies() != null)
                for (var ck : r.getCookies()) if (GateController.COOKIE.equals(ck.getName())) token = ck.getValue();
            Session s = Seal.verify(pub, Kind.session, token, Session.class);
            // 세션은 로그인한 IP 에 묶인다.
            if (!s.ip().equals(Web.clientIp(r, trustProxy))) throw new Deny(401, "로그인이 필요합니다");
            return new Checked(s, token);
        } catch (Seal.SealException e) {
            throw new Deny(401, "로그인이 필요합니다");
        }
    }

    @PostMapping("/logout")
    public void logout(HttpServletRequest r, HttpServletResponse w) {
        try {
            audit.tryLog(session(r).session(), "로그아웃", "", "성공", "");
        } catch (Deny ignored) {
        }
        setCookie(w, "", Duration.ZERO);
        w.setStatus(204);
    }

    /** 사무실로 요청을 넘긴다. 사용자가 보낸 신원 헤더는 버리고, 로비가 확인한 세션만 붙인다. */
    @RequestMapping("/api/**")
    public void api(HttpServletRequest r, HttpServletResponse w) throws IOException {
        Checked c = session(r);
        // 다른 사이트가 사용자 몰래 보낸 요청(CSRF)을 막는다.
        if (!List.of("GET", "HEAD").contains(r.getMethod()) && r.getHeader("X-Requested-With") == null)
            throw new Deny(403, "허용되지 않은 요청 형식");
        String token = c.token();
        Session s = c.session();
        long now = Seal.now();
        // 사용 중이면 세션을 연장하되, 최초 로그인 후 최대 시간은 넘기지 않는다.
        if (s.exp() - now < IDLE.toSeconds() - 300 && now - s.iat0() < MAX_SESSION.toSeconds()) {
            s = new Session(s.sub(), s.name(), s.utype(), s.tenant(), s.roles(), s.ip(), s.zone(), s.iat0(), now + IDLE.toSeconds(), s.jti());
            token = Seal.sign(key, Kind.session, s);
            setCookie(w, token, IDLE);
        }
        byte[] body = r.getInputStream().readNBytes((int) MAX_BODY + 1);
        if (body.length > MAX_BODY) throw new Deny(413, "요청이 너무 큼");
        Map<String, String> h = new LinkedHashMap<>();
        h.put("X-Session", token);
        if (r.getContentType() != null) h.put("Content-Type", r.getContentType());
        String url = coreUrl + r.getRequestURI() + (r.getQueryString() == null ? "" : "?" + r.getQueryString());
        Http.Resp resp = Http.send(r.getMethod(), url, h, body.length == 0 ? null : body);
        w.setStatus(resp.status());
        for (String name : RELAY) resp.headers().firstValue(name).ifPresent(v -> w.setHeader(name, v));
        w.getOutputStream().write(resp.body());
    }

    /** 화면이 쓰는 설정. 시연 모드에서만 계정 목록을 알려 준다. */
    @GetMapping("/config")
    public Map<String, Object> config() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("gate_url", gateUrl);
        m.put("demo", demo);
        if (demo) {
            List<Map<String, Object>> accounts = new ArrayList<>();
            for (Directory.User u : dir.users()) {
                Map<String, Object> a = new LinkedHashMap<>();
                a.put("id", u.id());
                a.put("name", u.name());
                a.put("type", u.type());
                a.put("partner", dir.partner(u.partner()).map(Directory.Partner::name).orElse(""));
                a.put("roles", u.roles());
                accounts.add(a);
            }
            m.put("accounts", accounts);
        }
        return m;
    }

    /** 시연 모드 전용: 인증 앱 없이 시연할 수 있게 현재 OTP 를 알려 준다. 운영 설정에서는 404. */
    @GetMapping("/demo/otp")
    public Map<String, String> demoOtp(@RequestParam String id) {
        if (!demo) throw new Deny(404, "없는 주소");
        return Map.of("otp", totp(creds.getOrDefault(id, new Cred("", "")).totp(), System.currentTimeMillis() / 1000));
    }

    // ---- 개발용 인증 수단 ----

    private static byte[] pbkdf2(String pw, byte[] salt) {
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(new PBEKeySpec(pw.toCharArray(), salt, PBKDF_ITER, 256)).getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static String hashPassword(String pw) {
        byte[] salt = Seal.random(16);
        return Base64.getEncoder().encodeToString(salt) + "$" + Base64.getEncoder().encodeToString(pbkdf2(pw, salt));
    }

    static boolean checkPassword(String stored, String pw) {
        byte[] salt = new byte[16], want = new byte[32];
        boolean valid = false;
        try {
            String[] p = stored.split("\\$");
            if (p.length == 2) {
                salt = Base64.getDecoder().decode(p[0]);
                want = Base64.getDecoder().decode(p[1]);
                valid = true;
            }
        } catch (IllegalArgumentException ignored) {
        }
        // 계정이 없어도 같은 시간이 걸리게 계산한다.
        return MessageDigest.isEqual(pbkdf2(pw, salt), want) && valid;
    }

    /** RFC 6238(30초, 6자리). */
    public static String totp(String secretB32, long epochSeconds) {
        try {
            byte[] k = base32(secretB32);
            if (k.length == 0) return "";
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(k, "HmacSHA1"));
            byte[] h = mac.doFinal(ByteBuffer.allocate(8).putLong(epochSeconds / 30).array());
            int off = h[h.length - 1] & 0x0f;
            int code = ((h[off] & 0x7f) << 24 | (h[off + 1] & 0xff) << 16 | (h[off + 2] & 0xff) << 8 | (h[off + 3] & 0xff)) % 1_000_000;
            return String.format("%06d", code);
        } catch (Exception e) {
            return "";
        }
    }

    static boolean checkTotp(String secret, String code) {
        long now = System.currentTimeMillis() / 1000;
        boolean ok = false;
        for (long d : new long[]{0, -30, 30}) {
            String want = totp(secret, now + d);
            ok |= !want.isEmpty() && MessageDigest.isEqual(want.getBytes(StandardCharsets.UTF_8), code.getBytes(StandardCharsets.UTF_8));
        }
        return ok;
    }

    private static byte[] base32(String s) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var out = new java.io.ByteArrayOutputStream();
        int buf = 0, bits = 0;
        for (char ch : s.toUpperCase().replace("=", "").toCharArray()) {
            int v = alphabet.indexOf(ch);
            if (v < 0) return new byte[0];
            buf = (buf << 5) | v;
            bits += 5;
            if (bits >= 8) {
                out.write((buf >> (bits - 8)) & 0xff);
                bits -= 8;
            }
        }
        return out.toByteArray();
    }
}
