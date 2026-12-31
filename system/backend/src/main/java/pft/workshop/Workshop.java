package pft.workshop;

import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import pft.Props;
import pft.common.Deny;
import pft.common.Http;
import pft.common.Seal;
import pft.common.Seal.*;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.*;

/**
 * 검사실. 파일 내용을 실제로 여는 코드는 전부 여기에 있다.
 *
 * 역할 셋(보안검사, 열람, 잠금 처리)은 서로 다른 파드로 띄우고 서로 다른 서명 열쇠를 준다.
 * 외부 통신이 없는 샌드박스에서 돌린다.
 */
public final class Workshop {
    private Workshop() {}

    static byte[] fetch(String vaultUrl, String area, String id, String grant) {
        return Http.send("GET", vaultUrl + "/blobs/" + area + "/" + id, Map.of("X-Grant", grant), null).check().body();
    }

    private static String nz(String s) { return s == null ? "" : s; }

    // ---- 보안검사 ----

    @RestController
    @ConditionalOnProperty(name = "pft.role", havingValue = "scan")
    public static class Scan {
        static final int ATTEMPTS = 3;          // 검사 시도 횟수
        static final long TIMEOUT_SECONDS = 60; // 한 번의 검사 제한 시간
        private final PrivateKey key;
        private final Keyring keys;
        private final String vaultUrl;
        private final Adapters.Scanner scanner;
        private final Adapters.Drm drm;
        private final ExecutorService pool = Executors.newCachedThreadPool();

        public Scan(Props p, Adapters.Scanner scanner, Adapters.Drm drm) {
            key = p.privateKey();
            keys = p.keyring();
            vaultUrl = Props.must("vault-url", p.vaultUrl());
            this.scanner = scanner;
            this.drm = drm;
        }

        @PostMapping("/scan")
        public Map<String, String> scan(@RequestBody JsonNode q) {
            String token = q.path("grant").asText(), area = q.path("area").asText(), purpose = q.path("purpose").asText();
            String exportId = q.path("export_id").asText(""), name = q.path("name").asText("");
            Grant g = keys.verifyGrant(token).grant();
            if (!"scan".equals(g.action())) throw new Deny(403, "검사 허가서가 올바르지 않음");
            boolean upload = "upload".equals(purpose);
            if (upload != "pending".equals(area) || !(upload || "export".equals(purpose)) || !exportId.equals(nz(g.exportId())))
                throw new Deny(400, "검사 목적과 대상이 맞지 않음");
            byte[] data = fetch(vaultUrl, area, g.versionId(), token);

            String result = "fail", reason, engine = "";
            try {
                // NASCA 파일이면 복호화한 뒤 검사한다. 복호화본은 메모리에만 있다가 사라진다.
                byte[] plain = drm.decrypt(data);
                Adapters.ScanResult r = null;
                Exception last = null;
                for (int i = 0; i < ATTEMPTS && r == null; i++) {
                    Future<Adapters.ScanResult> f = pool.submit(() -> scanner.scan(name, plain));
                    try {
                        r = f.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
                    } catch (ExecutionException e) {
                        last = e.getCause() instanceof Exception x ? x : e;
                    } catch (TimeoutException e) {
                        f.cancel(true);
                        last = new Exception("시간 초과");
                    }
                }
                if (r == null) {
                    // 오류·시간 초과는 통과가 아니다. 정해진 횟수를 넘기면 반려한다.
                    reason = "검사 불가(" + ATTEMPTS + "회 시도): " + Objects.requireNonNull(last).getMessage();
                } else {
                    reason = r.reason();
                    engine = r.engine();
                    if (r.pass()) result = "pass";
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                reason = "검사 중단";
            } catch (Exception e) {
                reason = "복호화 실패로 검사 불가";
            }
            ScanStamp st = new ScanStamp(g.versionId(), Seal.sha256(data), result, reason, engine, purpose, exportId, Seal.now());
            return Map.of("stamp", Seal.sign(key, Kind.scan, st));
        }
    }

    // ---- 열람 ----

    /**
     * 파일을 열어 화면으로 보낼 내용을 만든다.
     * TODO(연동): 문서 형식의 웹 열람·편집은 ONLYOFFICE 가 이 자리에서 맡는다. 지금은 원문과 워터마크 정보만 돌려준다.
     */
    @RestController
    @ConditionalOnProperty(name = "pft.role", havingValue = "view")
    public static class View {
        private final Keyring keys;
        private final String vaultUrl;

        public View(Props p) {
            keys = p.keyring();
            vaultUrl = Props.must("vault-url", p.vaultUrl());
        }

        @PostMapping("/render")
        public ResponseEntity<byte[]> render(@RequestHeader("X-Grant") String token) {
            var gs = keys.verifyGrant(token);
            String area = switch (gs.grant().action()) {
                case "read", "download" -> "clean";
                case "quarantine_read" -> "quarantine";
                default -> throw new Deny(403, "열람용 허가서가 아님");
            };
            byte[] data = fetch(vaultUrl, area, gs.grant().versionId(), token);
            String mark = gs.session().sub() + " | " + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"))
                    + " | " + gs.session().ip();
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .header("X-Watermark", URLEncoder.encode(mark, StandardCharsets.UTF_8).replace("+", "%20")).body(data);
        }
    }

    // ---- 잠금(DRM) 처리 ----

    @RestController
    @ConditionalOnProperty(name = "pft.role", havingValue = "drm")
    public static class Protect {
        private final PrivateKey key;
        private final Keyring keys;
        private final String vaultUrl;
        private final Adapters.Drm drm;

        public Protect(Props p, Adapters.Drm drm) {
            key = p.privateKey();
            keys = p.keyring();
            vaultUrl = Props.must("vault-url", p.vaultUrl());
            this.drm = drm;
        }

        @PostMapping("/protect")
        public Map<String, String> protect(@RequestBody JsonNode q) throws Exception {
            String token = q.path("grant").asText();
            Grant g = keys.verifyGrant(token).grant();
            if (!"drm".equals(g.action())) throw new Deny(403, "잠금 처리 허가서가 올바르지 않음");
            // 검사와 결재가 끝난 건만 잠금 처리한다. 사무실의 말이 아니라 도장을 직접 본다.
            ApprovalStamp ap;
            ScanStamp sc;
            try {
                ap = Seal.verify(keys.approval(), Kind.approval, q.path("approval").asText(), ApprovalStamp.class);
                sc = Seal.verify(keys.scan(), Kind.scan, q.path("scan").asText(), ScanStamp.class);
            } catch (SealException e) {
                throw new Deny(403, "검사 또는 결재 도장이 올바르지 않음");
            }
            if (!"pass".equals(sc.result()) || !"export".equals(sc.purpose()) || !Objects.equals(sc.exportId(), ap.exportId())
                    || !Objects.equals(sc.sha256(), ap.sha256()) || !Objects.equals(ap.exportId(), g.exportId())
                    || !Objects.equals(ap.versionId(), g.versionId()) || !Objects.equals(ap.tenant(), g.tenant())
                    || Objects.equals(ap.requester(), ap.approver()))
                throw new Deny(403, "도장과 허가서의 내용이 서로 맞지 않음");
            byte[] data = fetch(vaultUrl, "clean", g.versionId(), token);
            if (!Seal.sha256(data).equals(ap.sha256())) throw new Deny(409, "결재된 내용과 현재 파일이 다름");
            byte[] out;
            try {
                out = drm.protect(drm.decrypt(data), new Adapters.Policy(ap.exportId(), ap.recipients(), ap.expiresAt()));
            } catch (Exception e) {
                throw new Deny(502, "DRM 적용 실패");
            }
            Http.send("PUT", vaultUrl + "/outbox/" + ap.exportId(), Map.of("X-Grant", token), out).check();
            DrmStamp st = new DrmStamp(ap.exportId(), ap.versionId(), ap.sha256(), Seal.sha256(out), ap.tenant(), ap.recipients(), Seal.now());
            return Map.of("stamp", Seal.sign(key, Kind.drm, st));
        }
    }
}
