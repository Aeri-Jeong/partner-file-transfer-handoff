package pft;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import pft.common.Http;
import pft.common.Seal;
import pft.common.Seal.*;
import pft.portal.PortalController;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 통합 시험. 모든 방을 띄우고 정상 업무와 침투 시나리오를 실제 HTTP 로 돌린다.
 * "이 방이 뚫렸다"는 상황은 그 방의 서명 열쇠로 위조 증서를 만들어 재현한다.
 */
class SecurityScenariosTest {
    static final String INTERNAL = "10.1.1.1", ALPHA_RBS = "172.16.10.5", BETA_RBS = "172.16.20.5", OUTSIDE = "203.0.113.9";

    static final String DIRECTORY = """
            {"internal_cidrs":["10.0.0.0/8"],
             "partners":[{"id":"alpha","name":"알파설비","rbs_cidrs":["172.16.10.0/24"],"contract_end":"2099-12-31"},
                         {"id":"beta","name":"베타장비","rbs_cidrs":["172.16.20.0/24"],"contract_end":"2099-12-31"}],
             "users":[{"id":"owner","name":"김소유","type":"employee"},
                      {"id":"boss","name":"박결재","type":"employee"},
                      {"id":"locktest","name":"잠금시험","type":"employee"},
                      {"id":"auditor","name":"이감사","type":"employee","roles":["auditor"]},
                      {"id":"admin","name":"최관리","type":"employee","roles":["sysadmin"]},
                      {"id":"akim","name":"알파 김","type":"partner","partner":"alpha"},
                      {"id":"alee","name":"알파 이","type":"partner","partner":"alpha"},
                      {"id":"bpark","name":"베타 박","type":"partner","partner":"beta"}]}""";

    static DevStack s;

    @BeforeAll
    static void start() throws Exception {
        s = new DevStack(Files.createTempDirectory("pft-test-"), DIRECTORY, 0, 0);
    }

    @AfterAll
    static void stop() {
        if (s != null) s.close();
    }

    // ---- 시험용 클라이언트 ----

    static class Client {
        final String ip;
        String cookie = "";

        Client(String ip) { this.ip = ip; }

        Http.Resp send(String method, String url, String contentType, byte[] body) {
            Map<String, String> h = new LinkedHashMap<>();
            h.put("X-Forwarded-For", ip);
            h.put("X-Requested-With", "test");
            if (contentType != null) h.put("Content-Type", contentType);
            if (!cookie.isEmpty()) h.put("Cookie", "pft_session=" + cookie);
            return Http.send(method, url, h, body);
        }

        Http.Resp call(String method, String path, Object in) {
            try {
                return send(method, s.url.get("portal") + path, "application/json", in == null ? null : Seal.JSON.writeValueAsBytes(in));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        int code(String method, String path, Object in) { return call(method, path, in).status(); }

        JsonNode get(String path) {
            Http.Resp r = call("GET", path, null);
            assertEquals(200, r.status(), path);
            return r.json();
        }

        Http.Resp upload(String path, Map<String, String> fields, String name, String content) {
            String boundary = "----pft" + System.nanoTime();
            var out = new ByteArrayOutputStream();
            try {
                for (var e : fields.entrySet())
                    out.write(("--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + e.getKey() + "\"\r\n\r\n" + e.getValue() + "\r\n").getBytes(StandardCharsets.UTF_8));
                out.write(("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name
                        + "\"\r\nContent-Type: text/plain\r\n\r\n" + content + "\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
            return send("POST", s.url.get("portal") + path, "multipart/form-data; boundary=" + boundary, out.toByteArray());
        }

        Http.Resp download(String exportId) { return send("GET", s.url.get("gate") + "/exports/" + exportId + "/download", null, null); }
    }

    static int loginCode(Client c, String id, boolean external, String password, boolean otp) {
        Map<String, String> q = new LinkedHashMap<>();
        q.put("id", id);
        q.put("password", password);
        if (otp) q.put("otp", PortalController.totp(DevStack.TOTP_SECRET, System.currentTimeMillis() / 1000));
        Http.Resp r = c.call("POST", external ? "/export-login" : "/login", q);
        for (String v : r.headers().allValues("Set-Cookie"))
            if (v.startsWith("pft_session=")) c.cookie = v.substring("pft_session=".length(), v.indexOf(';'));
        return r.status();
    }

    static Client login(String id, String ip) {
        Client c = new Client(ip);
        assertEquals(200, loginCode(c, id, false, DevStack.PASSWORD, true), id + " 로그인");
        return c;
    }

    static Client loginOutside(String id) {
        Client c = new Client(OUTSIDE);
        assertEquals(200, loginCode(c, id, true, DevStack.PASSWORD, true), id + " 사외 수신용 로그인");
        return c;
    }

    static String in(long seconds) { return Instant.now().plusSeconds(seconds).toString(); }

    /** 검사가 끝날 때까지 기다린다. */
    static JsonNode waitFile(Client owner, String id, int versions) throws InterruptedException {
        for (int i = 0; i < 300; i++) {
            Http.Resp r = owner.call("GET", "/api/files/" + id, null);
            if (r.status() == 200) {
                JsonNode f = r.json();
                boolean done = !f.path("status").asText().equals("SCANNING") && f.path("versions").size() >= versions;
                for (JsonNode v : f.path("versions")) done &= !v.path("status").asText().equals("SCANNING");
                if (done) return f;
            }
            Thread.sleep(20);
        }
        return fail("검사가 끝나지 않음");
    }

    static String waitExport(Client c, String box, String id) throws InterruptedException {
        for (int i = 0; i < 300; i++) {
            for (JsonNode x : c.get("/api/exports?box=" + box))
                if (x.path("id").asText().equals(id) && !x.path("status").asText().equals("SCANNING")) return x.path("status").asText();
            Thread.sleep(20);
        }
        return fail("반출 상태가 바뀌지 않음");
    }

    record Setup(Client owner, String fileId, JsonNode file) {
        String versionId() { return file.path("versions").get(0).path("id").asText(); }
        String sha() { return file.path("versions").get(0).path("sha256").asText(); }
    }

    /** owner 가 알파설비 공간에 파일을 올리고 akim 에게 공유한 상태를 만든다. */
    static Setup setup(String content, String... perms) throws Exception {
        Client owner = login("owner", INTERNAL);
        Http.Resp sp = owner.call("POST", "/api/spaces", Map.of("name", "알파 협업", "partner_id", "alpha"));
        assertEquals(201, sp.status());
        List<String> p = perms.length == 0 ? List.of("view", "download") : List.of(perms);
        String shares = Seal.JSON.writeValueAsString(List.of(Map.of("user_id", "akim", "perms", p, "expires_at", in(86400))));
        Http.Resp up = owner.upload("/api/files", Map.of("space_id", sp.json().path("id").asText(), "shares", shares), "equipment-log.txt", content);
        assertEquals(201, up.status(), new String(up.body(), StandardCharsets.UTF_8));
        String id = up.json().path("id").asText();
        return new Setup(owner, id, waitFile(owner, id, 1));
    }

    static String text(Http.Resp r) { return new String(r.body(), StandardCharsets.UTF_8); }

    // ---- 정상 업무와 협력사 사이의 벽 ----

    @Test
    void 공유받은_협력사만_열람하고_다른_협력사는_막힌다() throws Exception {
        Setup t = setup("정상 설비 로그 2026-12-31");
        assertEquals("ACTIVE", t.file().path("status").asText(), "검사 통과 후 정상");
        Client akim = login("akim", ALPHA_RBS);
        JsonNode list = akim.get("/api/files");
        assertTrue(list.size() >= 1 && list.toString().contains(t.fileId()), "공유받은 협력사에게 파일이 보여야 함");
        Http.Resp view = akim.call("GET", "/api/files/" + t.fileId() + "/content", null);
        assertEquals(200, view.status());
        assertEquals("정상 설비 로그 2026-12-31", text(view));
        assertTrue(view.header("X-Watermark").contains("akim"), "워터마크에 사용자 ID");
        assertEquals(200, akim.code("GET", "/api/files/" + t.fileId() + "/content?mode=download", null), "RBS 내 다운로드");

        Client bpark = login("bpark", BETA_RBS);
        assertFalse(bpark.get("/api/files").toString().contains(t.fileId()), "다른 협력사에게 보이면 안 됨");
        assertEquals(403, bpark.code("GET", "/api/files/" + t.fileId() + "/content", null), "다른 협력사의 열람");
        assertEquals(403, bpark.code("GET", "/api/files/" + t.fileId(), null), "다른 협력사의 파일 조회");
        assertEquals(400, t.owner().code("POST", "/api/files/" + t.fileId() + "/shares",
                Map.of("user_id", "bpark", "perms", List.of("view"), "expires_at", in(3600))), "알파 공간 파일을 베타 직원에게 공유");
        assertEquals(400, t.owner().code("POST", "/api/files/" + t.fileId() + "/shares",
                Map.of("user_id", "alee", "perms", List.of("view"))), "만료일 없는 공유");

        assertEquals(403, loginOutside("akim").code("GET", "/api/files/" + t.fileId() + "/content", null), "사외에서의 파일 열람");
        assertEquals(403, login("admin", INTERNAL).code("GET", "/api/files/" + t.fileId() + "/content", null), "시스템관리자의 내용 열람");

        String shareId = t.owner().get("/api/files/" + t.fileId()).path("shares").get(0).path("id").asText();
        assertEquals(204, t.owner().code("DELETE", "/api/files/" + t.fileId() + "/shares/" + shareId, null));
        assertEquals(403, akim.code("GET", "/api/files/" + t.fileId() + "/content", null), "회수된 뒤의 열람");
    }

    // ---- 두 번째 자물쇠: 사무실의 권한 판정이 틀려도 열쇠가 나오지 않는다 ----

    @Test
    void 사무실이_잘못된_허가서를_내도_열쇠_보관소가_막는다() throws Exception {
        Setup t = setup("알파설비 전용 자료");
        Client akim = login("akim", ALPHA_RBS), bpark = login("bpark", BETA_RBS);
        java.util.function.BiFunction<String, String, Integer> render = (session, tenant) -> {
            // 사무실에 버그가 있어(또는 장악돼) 이런 허가서가 발급됐다고 가정한다.
            String g = Seal.sign(s.core.getPrivate(), Kind.grant, new Grant(session, "read", t.fileId(), t.versionId(), tenant, t.sha(), "", Seal.now() + 60, "t"));
            return Http.send("POST", s.url.get("view") + "/render", Map.of("X-Grant", g), null).status();
        };
        assertEquals(200, render.apply(akim.cookie, "alpha"), "대조군: 알파 직원의 정상 허가서");
        assertEquals(403, render.apply(bpark.cookie, "alpha"), "베타 직원 + 알파 파일 허가서");
        assertEquals(403, render.apply(bpark.cookie, "beta"), "베타 직원 + 협력사 구분을 베타로 속인 허가서");
        // 가짜 신원까지 만들어도, 신원은 다른 열쇠로 서명되므로 통하지 않는다.
        String fake = Seal.sign(s.core.getPrivate(), Kind.session, new Session("akim", "", "partner", "alpha", List.of(), "", "rbs", 0, Seal.now() + 60, "x"));
        assertEquals(401, render.apply(fake, "alpha"), "사무실 열쇠로 위조한 세션");
        // 금고에 직접 요청해도 같다.
        String g = Seal.sign(s.core.getPrivate(), Kind.grant, new Grant(bpark.cookie, "read", t.fileId(), t.versionId(), "alpha", t.sha(), "", Seal.now() + 60, "t"));
        assertEquals(403, Http.send("GET", s.url.get("vault") + "/blobs/clean/" + t.versionId(), Map.of("X-Grant", g), null).status(), "금고 직접 요청");
        // 저장된 파일은 암호문이다.
        byte[] raw = Files.readAllBytes(s.dataDir.resolve("vault/clean/" + t.versionId() + ".bin"));
        assertFalse(new String(raw, StandardCharsets.UTF_8).contains("알파설비"), "금고의 파일은 암호화돼 있어야 함");
    }

    // ---- 보안검사: 통과가 아니면 정상이 될 수 없다 ----

    @Test
    void 검사에_걸리거나_검사하지_못한_파일은_격리된다() throws Exception {
        Setup t = setup("이 문서는 국가핵심기술 공정 조건을 담고 있음");
        assertEquals("REJECTED", t.file().path("status").asText());
        assertTrue(t.file().path("versions").get(0).path("reject_reason").asText().contains("금칙어"));
        assertEquals(403, login("akim", ALPHA_RBS).code("GET", "/api/files/" + t.fileId() + "/content", null), "반려 파일의 공유 대상 열람");
        assertEquals(403, t.owner().code("GET", "/api/files/" + t.fileId() + "/content", null), "반려 파일의 소유자 열람");

        // 격리 파일은 보안감사만 본다
        Client auditor = login("auditor", INTERNAL);
        assertTrue(auditor.get("/api/quarantine").toString().contains(t.versionId()), "격리 목록에 있어야 함");
        Http.Resp q = auditor.call("GET", "/api/quarantine/" + t.versionId() + "/content", null);
        assertEquals(200, q.status());
        assertTrue(text(q).contains("국가핵심기술"));
        for (String who : List.of("owner", "admin"))
            assertEquals(403, login(who, INTERNAL).code("GET", "/api/quarantine/" + t.versionId() + "/content", null), who + "의 격리 파일 열람");

        // 보안모듈이 응답하지 않으면 통과가 아니라 반려
        Setup err = setup("SCAN-ERROR 를 일으키는 파일");
        assertEquals("REJECTED", err.file().path("status").asText(), "검사 오류는 통과가 될 수 없음");
        assertTrue(err.file().path("versions").get(0).path("reject_reason").asText().contains("검사 불가"));

        // 금고는 검사실 도장 없이는 정상 칸으로 옮기지 않는다 (사무실 장악 가정)
        byte[] data = "검사받지 않은 파일".getBytes(StandardCharsets.UTF_8);
        String id = "vforged" + System.nanoTime(), sha = Seal.sha256(data);
        String g = Seal.sign(s.core.getPrivate(), Kind.grant, new Grant(t.owner().cookie, "store", "f", id, "alpha", sha, "", Seal.now() + 60, "t"));
        assertEquals(201, Http.send("PUT", s.url.get("vault") + "/blobs/pending/" + id, Map.of("X-Grant", g), data).status(), "검사 대기 칸 입고");
        String forged = Seal.sign(s.core.getPrivate(), Kind.scan, new ScanStamp(id, sha, "pass", "", "", "upload", "", Seal.now()));
        Http.Resp mv = Http.send("POST", s.url.get("vault") + "/move", Map.of("Content-Type", "application/json"),
                Seal.JSON.writeValueAsBytes(Map.of("version_id", id, "stamp", forged)));
        assertEquals(403, mv.status(), "사무실 열쇠로 찍은 검사 도장");
        assertFalse(Files.exists(s.dataDir.resolve("vault/clean/" + id + ".bin")), "검사받지 않은 파일이 정상 칸에 있으면 안 됨");
    }

    // ---- 세 번째 자물쇠: 반출구는 도장 세 개가 있어야만 열린다 ----

    static Map<String, Object> exportReq(String fileId, String approver, List<String> recipients, long seconds, int max) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("file_id", fileId);
        m.put("recipients", recipients);
        m.put("reason", "설비 점검 협의");
        m.put("expires_at", in(seconds));
        m.put("max_downloads", max);
        m.put("approver", approver);
        return m;
    }

    static String request(Setup t) throws Exception {
        Http.Resp r = t.owner().call("POST", "/api/exports", exportReq(t.fileId(), "boss", List.of("akim"), 2 * 86400, 2));
        assertEquals(201, r.status(), text(r));
        String id = r.json().path("id").asText();
        assertEquals("PENDING_APPROVAL", waitExport(t.owner(), "requested", id), "검사 통과 후 결재 대기");
        return id;
    }

    @Test
    void 반출은_검사_결재_잠금_도장이_모두_있어야_나간다() throws Exception {
        Setup t = setup("반출 대상 설비 매뉴얼");
        Client boss = login("boss", INTERNAL);
        assertEquals(400, t.owner().code("POST", "/api/exports", exportReq(t.fileId(), "owner", List.of("akim"), 86400, 1)), "본인을 결재자로 지정");
        assertEquals(400, t.owner().code("POST", "/api/exports", exportReq(t.fileId(), "boss", List.of("bpark"), 86400, 1)), "다른 협력사 직원을 수신자로");
        assertEquals(400, t.owner().code("POST", "/api/exports", exportReq(t.fileId(), "boss", List.of("akim"), 365 * 86400L, 1)), "최대값을 넘는 유효기간");

        String ex = request(t);
        Client akimOut = loginOutside("akim");
        assertEquals(403, akimOut.download(ex).status(), "결재 전 다운로드");
        assertEquals(403, t.owner().code("POST", "/api/exports/" + ex + "/decision", Map.of("approve", true)), "신청자 본인의 결재");
        Http.Resp ok = boss.call("POST", "/api/exports/" + ex + "/decision", Map.of("approve", true, "comment", "승인"));
        assertEquals(200, ok.status(), text(ok));
        assertEquals("RELEASED", ok.json().path("status").asText());

        // 지정 수신자가 사외에서 받는다. 받은 파일은 DRM 이 걸린 반출본이다.
        Http.Resp got = akimOut.download(ex);
        assertEquals(200, got.status(), text(got));
        assertTrue(text(got).startsWith("NASCA-MOCK\n") && text(got).contains("반출 대상 설비 매뉴얼"), "DRM 이 적용된 반출본");
        Client aleeOut = loginOutside("alee");
        assertEquals(403, aleeOut.download(ex).status(), "같은 협력사의 비수신자");
        assertEquals(403, loginOutside("bpark").download(ex).status(), "다른 협력사");
        assertEquals(200, akimOut.download(ex).status(), "두 번째 다운로드");
        assertEquals(403, akimOut.download(ex).status(), "횟수 초과");

        String ex2 = request(t);
        boss.call("POST", "/api/exports/" + ex2 + "/decision", Map.of("approve", true));
        assertEquals(204, t.owner().code("POST", "/api/exports/" + ex2 + "/revoke", null), "신청자의 회수");
        assertEquals(403, akimOut.download(ex2).status(), "회수된 뒤 다운로드");

        String ex3 = request(t);
        boss.call("POST", "/api/exports/" + ex3 + "/decision", Map.of("approve", false, "comment", "사유 불충분"));
        assertEquals(403, akimOut.download(ex3).status(), "반려된 건 다운로드");

        // --- 사무실이 장악됐다고 가정: 결재 없이 반출을 시도한다 ---
        String ex4 = request(t);
        long now = Seal.now();
        var corePriv = s.core.getPrivate();
        String scan = Seal.sign(corePriv, Kind.scan, new ScanStamp(t.versionId(), t.sha(), "pass", "", "", "export", ex4, now));
        String forgedApproval = Seal.sign(corePriv, Kind.approval, new ApprovalStamp(ex4, t.versionId(), t.sha(), "alpha", "owner", "boss", List.of("akim"), now + 3600, 5, now));
        String g = Seal.sign(corePriv, Kind.grant, new Grant(t.owner().cookie, "drm", t.fileId(), t.versionId(), "alpha", t.sha(), ex4, now + 60, "t"));
        Http.Resp p = Http.send("POST", s.url.get("drm") + "/protect", Map.of("Content-Type", "application/json"),
                Seal.JSON.writeValueAsBytes(Map.of("grant", g, "scan", scan, "approval", forgedApproval)));
        assertEquals(403, p.status(), "위조한 결재 도장으로 잠금 처리");
        // 이미 반출된 건(ex)의 반출본을, 위조 도장으로 비수신자가 꺼내려 한다.
        String forged = Seal.sign(corePriv, Kind.approval, new ApprovalStamp(ex, t.versionId(), t.sha(), "alpha", "owner", "boss", List.of("alee"), now + 3600, 5, now));
        Map<String, String> h = Map.of("X-Session", aleeOut.cookie, "X-Scan-Stamp", scan, "X-Approval-Stamp", forged, "X-DRM-Stamp", "drm.x.y");
        assertEquals(403, Http.send("GET", s.url.get("vault") + "/outbox/" + ex, h, null).status(), "위조 도장으로 금고의 반출본 요청");
        // 결재 시스템은 본인 결재를 직접 막는다 (사무실이 결재 요청서를 조작해도)
        String req = Seal.sign(corePriv, Kind.exportreq, new ExportReq(ex4, t.versionId(), t.sha(), "alpha", "boss", "boss", List.of("akim"), now + 3600, 1, now + 60));
        Http.Resp d = Http.send("POST", s.url.get("approval") + "/decide", Map.of("Content-Type", "application/json"),
                Seal.JSON.writeValueAsBytes(Map.of("session", boss.cookie, "request", req, "approve", true)));
        assertEquals(403, d.status(), "결재 시스템의 본인 결재 차단");
    }

    // ---- 이력: 지울 수도 고칠 수도 없다 ----

    @Test
    void 이력은_모두_남고_고치면_검증이_잡아낸다() throws Exception {
        Setup t = setup("이력 시험용 파일");
        login("akim", ALPHA_RBS).call("GET", "/api/files/" + t.fileId() + "/content", null);
        login("bpark", BETA_RBS).call("GET", "/api/files/" + t.fileId() + "/content", null);

        assertEquals(403, t.owner().code("GET", "/api/audit", null), "일반 임직원의 이력 조회");
        Client auditor = login("auditor", INTERNAL);
        Set<String> seen = new HashSet<>();
        for (JsonNode e : auditor.get("/api/audit?limit=1000&target=" + t.fileId()))
            seen.add(e.path("actor").asText() + "/" + e.path("action").asText() + "/" + e.path("result").asText());
        for (String k : List.of("owner/업로드/성공", "akim/웹 열람/성공", "bpark/웹 열람/차단")) assertTrue(seen.contains(k), "이력에 " + k + " 가 없음: " + seen);
        seen.clear();
        for (JsonNode e : auditor.get("/api/audit?limit=1000&target=" + t.versionId())) seen.add(e.path("actor").asText() + "/" + e.path("action").asText() + "/" + e.path("src").asText());
        for (String k : List.of("owner/보안검사/core", "akim/금고 출고/vault")) assertTrue(seen.contains(k), "이력에 " + k + " 가 없음: " + seen);
        assertTrue(auditor.get("/api/audit/verify").path("ok").asBoolean(), "정상 이력의 검증");

        // 누군가 이력 파일을 직접 고친다
        Path file = s.dataDir.resolve("audit/audit.jsonl");
        byte[] raw = Files.readAllBytes(file);
        String tampered = new String(raw, StandardCharsets.UTF_8).replaceFirst("\"actor\":\"bpark\"", "\"actor\":\"nobody\"");
        assertNotEquals(new String(raw, StandardCharsets.UTF_8), tampered, "시험 준비: 바꿀 기록이 있어야 함");
        try {
            Files.writeString(file, tampered);
            assertFalse(auditor.get("/api/audit/verify").path("ok").asBoolean(), "고쳐진 이력을 검증이 잡아내야 함");
            // 건물 밖 사본은 원본 그대로 남아 있다
            assertArrayEquals(raw, Files.readAllBytes(s.dataDir.resolve("worm/audit.jsonl")), "사본은 원본과 같아야 함");
        } finally {
            Files.write(file, raw); // 다른 시험을 위해 되돌린다
        }
    }

    // ---- 로비: 접속 위치와 로그인 ----

    @Test
    void 로비는_접속_위치와_인증을_확인한다() {
        assertEquals(403, loginCode(new Client(OUTSIDE), "owner", false, DevStack.PASSWORD, true), "등록되지 않은 위치");
        assertEquals(403, loginCode(new Client(ALPHA_RBS), "owner", false, DevStack.PASSWORD, true), "임직원이 협력사 지정 장소에서");
        assertEquals(403, loginCode(new Client(BETA_RBS), "akim", false, DevStack.PASSWORD, true), "협력사가 다른 협력사 지정 장소에서");
        assertEquals(403, loginCode(new Client(OUTSIDE), "owner", true, DevStack.PASSWORD, true), "임직원이 사외 수신용 주소로");
        assertEquals(401, loginCode(new Client(ALPHA_RBS), "alee", false, DevStack.PASSWORD, false), "협력사의 OTP 누락");
        for (int i = 0; i < 5; i++) assertEquals(401, loginCode(new Client(INTERNAL), "locktest", false, "wrong", true), "틀린 비밀번호");
        assertEquals(429, loginCode(new Client(INTERNAL), "locktest", false, DevStack.PASSWORD, true), "연속 실패 후 잠금");

        Client owner = login("owner", INTERNAL);
        assertEquals(200, owner.code("GET", "/api/me", null));
        Client stolen = new Client("10.9.9.9");
        stolen.cookie = owner.cookie;
        assertEquals(401, stolen.code("GET", "/api/me", null), "다른 IP 에서 훔친 세션");
        Map<String, String> noCsrf = Map.of("X-Forwarded-For", INTERNAL, "Cookie", "pft_session=" + owner.cookie, "Content-Type", "application/json");
        assertEquals(403, Http.send("POST", s.url.get("portal") + "/api/spaces", noCsrf, "{\"name\":\"x\",\"partner_id\":\"alpha\"}".getBytes()).status(), "CSRF");
        // 사용자가 신원 헤더를 직접 넣어도 로비가 버린다
        assertEquals(401, Http.send("GET", s.url.get("portal") + "/api/me", Map.of("X-Forwarded-For", INTERNAL, "X-Session", owner.cookie), null).status(), "신원 헤더 주입");
        assertEquals(401, Http.send("GET", s.url.get("portal") + "/api/me",
                Map.of("X-Forwarded-For", INTERNAL, "Authorization", "Bearer " + owner.cookie, "Cookie", "x=1"), null).status(), "쿠키 대신 토큰 헤더");
    }

    // ---- 편집(새 버전)과 삭제 ----

    @Test
    void 새_버전은_검사를_통과해야_현재_버전이_되고_삭제하면_격리된다() throws Exception {
        Setup t = setup("버전 1", "view", "edit");
        Client akim = login("akim", ALPHA_RBS);
        String v1 = t.file().path("current_version").asText();

        assertEquals(201, akim.upload("/api/files/" + t.fileId() + "/versions", Map.of(), "equipment-log.txt", "버전 2 (협력사 편집)").status(), "편집 권한자의 새 버전");
        JsonNode f = waitFile(t.owner(), t.fileId(), 2);
        String v2 = f.path("current_version").asText();
        assertNotEquals(v1, v2, "검사 통과한 새 버전이 현재 버전");
        assertEquals("버전 2 (협력사 편집)", text(akim.call("GET", "/api/files/" + t.fileId() + "/content", null)));

        // 검사에 걸린 새 버전은 격리되고 직전 버전이 유지된다
        akim.upload("/api/files/" + t.fileId() + "/versions", Map.of(), "equipment-log.txt", "버전 3 TOP-SECRET");
        f = waitFile(t.owner(), t.fileId(), 3);
        assertEquals(v2, f.path("current_version").asText(), "반려된 버전은 현재 버전이 될 수 없음");
        assertEquals("ACTIVE", f.path("status").asText());
        assertEquals("REJECTED", f.path("versions").get(2).path("status").asText());
        assertEquals(403, login("bpark", BETA_RBS).upload("/api/files/" + t.fileId() + "/versions", Map.of(), "x.txt", "침입").status(), "권한 없는 새 버전");

        // 삭제: 화면에서 사라지고 공유가 회수되며, 원본은 격리 보관된다
        assertEquals(403, akim.code("DELETE", "/api/files/" + t.fileId(), null), "협력사의 삭제");
        assertEquals(204, t.owner().code("DELETE", "/api/files/" + t.fileId(), null), "소유자의 삭제");
        assertEquals(403, akim.code("GET", "/api/files/" + t.fileId() + "/content", null), "삭제된 파일 열람");
        String q = login("auditor", INTERNAL).get("/api/quarantine").toString();
        for (JsonNode v : f.path("versions")) assertTrue(q.contains(v.path("id").asText()), "모든 버전이 격리 목록에 있어야 함");
        for (String v : List.of(v1, v2)) assertTrue(Files.exists(s.dataDir.resolve("vault/quarantine/" + v + ".bin")), "삭제된 버전이 격리 칸에 있어야 함");
    }
}
