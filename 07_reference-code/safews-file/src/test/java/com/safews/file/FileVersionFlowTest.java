package com.safews.file;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.safews.file.audit.AuditService;
import com.safews.file.onlyoffice.JwtHs256;
import com.safews.file.scan.FakeSecurityScanAdapter;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** 버전 관리와 ONLYOFFICE 연동의 동작 규칙을 확인하는 테스트. 요구사항이 바뀌면 여기부터 고친다. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class FileVersionFlowTest {

    static final String JWT_SECRET = "test-jwt-secret-0123456789-0123456789";
    static final byte[] EDITED = "웹에서 편집한 내용".getBytes(StandardCharsets.UTF_8);
    static HttpServer fakeDocumentServer;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) throws Exception {
        Path storage = Files.createTempDirectory("safews-file-test");
        // ONLYOFFICE 대신 편집 결과 파일을 내려주는 가짜 서버
        fakeDocumentServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        fakeDocumentServer.createContext("/cache/output.docx", exchange -> {
            exchange.sendResponseHeaders(200, EDITED.length);
            exchange.getResponseBody().write(EDITED);
            exchange.close();
        });
        fakeDocumentServer.start();
        registry.add("safews.storage.root", storage::toString);
        registry.add("safews.onlyoffice.jwt-secret", () -> JWT_SECRET);
        registry.add("safews.onlyoffice.document-server-url",
                () -> "http://127.0.0.1:" + fakeDocumentServer.getAddress().getPort());
    }

    @AfterAll
    static void stop() {
        fakeDocumentServer.stop(0);
    }

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired AuditService audit;

    // ---------------------------------------------------------------- 도우미

    MockHttpServletRequestBuilder as(String user, MockHttpServletRequestBuilder b) {
        return b.header("X-User-Id", user);
    }

    MockMultipartFile file(String name, String content) {
        return new MockMultipartFile("file", name, "application/octet-stream", content.getBytes(StandardCharsets.UTF_8));
    }

    long upload(String user, String name, String content) throws Exception {
        String body = mvc.perform(as(user, multipart("/api/file/files").file(file(name, content))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return json.readTree(body).get("fileId").asLong();
    }

    JsonNode addVersion(String user, long fileId, String content, Integer base) throws Exception {
        var req = multipart("/api/file/files/{id}/versions", fileId).file(file("x", content));
        if (base != null) req.param("baseVersionNo", String.valueOf(base));
        return json.readTree(mvc.perform(as(user, req)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
    }

    String download(String user, long fileId, Integer versionNo) throws Exception {
        var req = versionNo == null ? get("/api/file/files/{id}/download", fileId)
                : get("/api/file/files/{id}/versions/{no}/download", fileId, versionNo);
        return new String(mvc.perform(as(user, req)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsByteArray(), StandardCharsets.UTF_8);
    }

    void share(long fileId, String target, boolean view, boolean edit, boolean down, boolean history) throws Exception {
        Map<String, Object> body = Map.of("userId", target, "canView", view, "canEdit", edit,
                "canDownload", down, "canViewHistory", history);
        mvc.perform(as("owner", put("/api/file/files/{id}/permissions", fileId))
                .contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body)))
                .andExpect(status().isOk());
    }

    // ---------------------------------------------------------------- 버전 관리

    @Test
    void 새_버전을_올려도_이전_버전을_그대로_받을_수_있다() throws Exception {
        long id = upload("owner", "보고서.txt", "첫 번째 내용");
        addVersion("owner", id, "두 번째 내용", 1);

        assertThat(download("owner", id, null)).isEqualTo("두 번째 내용");
        assertThat(download("owner", id, 1)).isEqualTo("첫 번째 내용");
        assertThat(download("owner", id, 2)).isEqualTo("두 번째 내용");

        mvc.perform(as("owner", get("/api/file/files/{id}/versions", id)))
                .andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[0].versionNo").value(2))
                .andExpect(jsonPath("$[1].versionNo").value(1));
    }

    @Test
    void 내가_본_버전_이후에_다른_사람이_올렸으면_충돌로_알려준다() throws Exception {
        long id = upload("owner", "a.txt", "v1");
        addVersion("owner", id, "v2", 1);

        mvc.perform(as("owner", multipart("/api/file/files/{id}/versions", id).file(file("x", "늦은 수정"))
                        .param("baseVersionNo", "1")))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("VERSION_CONFLICT"));
        assertThat(download("owner", id, null)).isEqualTo("v2");
    }

    @Test
    void 되돌리기는_옛_버전을_복사한_새_버전을_만든다() throws Exception {
        long id = upload("owner", "a.txt", "원래 내용");
        addVersion("owner", id, "잘못 고친 내용", 1);

        mvc.perform(as("owner", post("/api/file/files/{id}/versions/1/restore", id)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.versionNo").value(3))
                .andExpect(jsonPath("$.source").value("RESTORE"))
                .andExpect(jsonPath("$.restoredFromVersionNo").value(1));

        assertThat(download("owner", id, null)).isEqualTo("원래 내용");
        assertThat(download("owner", id, 2)).isEqualTo("잘못 고친 내용");   // 이력은 그대로 남는다
    }

    @Test
    void 검사에서_반려된_버전은_격리되고_직전_버전이_유지된다() throws Exception {
        long id = upload("owner", "a.txt", "정상 내용");
        JsonNode rejected = addVersion("owner", id, "유출 금지 " + FakeSecurityScanAdapter.BLOCK_MARKER, 1);

        assertThat(rejected.get("status").asText()).isEqualTo("REJECTED");
        assertThat(rejected.get("versionNo").asInt()).isEqualTo(2);
        assertThat(download("owner", id, null)).isEqualTo("정상 내용");
        // 반려된 버전은 소유자도 받을 수 없다
        mvc.perform(as("owner", get("/api/file/files/{id}/versions/2/download", id))).andExpect(status().isNotFound());
    }

    @Test
    void 첫_버전이_반려되면_파일은_열_수_없다() throws Exception {
        String body = mvc.perform(as("owner", multipart("/api/file/files")
                        .file(file("bad.txt", FakeSecurityScanAdapter.BLOCK_MARKER))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("REJECTED"))
                .andReturn().getResponse().getContentAsString();
        long id = json.readTree(body).get("fileId").asLong();
        mvc.perform(as("owner", get("/api/file/files/{id}/download", id))).andExpect(status().isNotFound());
    }

    // ---------------------------------------------------------------- 권한

    @Test
    void 공유받지_않은_사용자는_아무것도_할_수_없다() throws Exception {
        long id = upload("owner", "a.txt", "내용");
        mvc.perform(as("stranger", get("/api/file/files/{id}/download", id))).andExpect(status().isForbidden());
        mvc.perform(as("stranger", get("/api/file/files/{id}/versions", id))).andExpect(status().isForbidden());
        mvc.perform(as("stranger", multipart("/api/file/files/{id}/versions", id).file(file("x", "침입"))))
                .andExpect(status().isForbidden());
        mvc.perform(as("stranger", delete("/api/file/files/{id}", id))).andExpect(status().isForbidden());
        mvc.perform(get("/api/file/files")).andExpect(status().isUnauthorized());
    }

    @Test
    void 이전_버전_권한이_없으면_현재_버전만_보고_받을_수_있다() throws Exception {
        long id = upload("owner", "a.txt", "v1 내용");
        addVersion("owner", id, "v2 내용", 1);
        share(id, "partner", true, false, true, false);

        assertThat(download("partner", id, null)).isEqualTo("v2 내용");
        mvc.perform(as("partner", get("/api/file/files/{id}/versions/1/download", id)))
                .andExpect(status().isForbidden());
        mvc.perform(as("partner", get("/api/file/files/{id}/versions", id)))
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].versionNo").value(2));
        // 보기 권한만으로는 새 버전을 올릴 수 없다
        mvc.perform(as("partner", multipart("/api/file/files/{id}/versions", id).file(file("x", "수정"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void 삭제하면_목록에서_사라지고_받을_수_없다() throws Exception {
        long id = upload("owner", "a.txt", "내용");
        mvc.perform(as("owner", delete("/api/file/files/{id}", id))).andExpect(status().isNoContent());
        mvc.perform(as("owner", get("/api/file/files/{id}/download", id))).andExpect(status().isNotFound());
    }

    @Test
    void 감사_로그는_거부도_남기고_위변조_검증을_통과한다() throws Exception {
        long id = upload("owner", "a.txt", "내용");
        mvc.perform(as("stranger", get("/api/file/files/{id}/download", id))).andExpect(status().isForbidden());
        download("owner", id, null);
        assertThat(audit.verifyChain()).isTrue();
    }

    // ---------------------------------------------------------------- ONLYOFFICE

    @Test
    void 편집_설정은_권한을_반영하고_서명된다() throws Exception {
        long id = upload("owner", "문서.docx", "docx 내용");
        share(id, "viewer", true, false, false, false);

        String body = mvc.perform(as("viewer", get("/api/file/onlyoffice/config").param("fileId", "" + id)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.editorConfig.mode").value("view"))
                .andExpect(jsonPath("$.document.permissions.edit").value(false))
                .andExpect(jsonPath("$.document.permissions.download").value(false))
                .andExpect(jsonPath("$.document.permissions.print").value(false))
                .andExpect(jsonPath("$.document.permissions.copy").value(false))
                .andExpect(jsonPath("$.document.key").value("f" + id + "-v1"))
                .andReturn().getResponse().getContentAsString();

        JsonNode config = json.readTree(body);
        Map<String, Object> claims = JwtHs256.verify(config.get("token").asText(), JWT_SECRET);
        assertThat(((Map<?, ?>) claims.get("document")).get("key")).isEqualTo("f" + id + "-v1");

        // 보기 권한만 있는 사용자는 편집 모드를 열 수 없다
        mvc.perform(as("viewer", get("/api/file/onlyoffice/config").param("fileId", "" + id).param("mode", "edit")))
                .andExpect(status().isForbidden());
    }

    @Test
    void 서명된_주소로만_파일을_받을_수_있다() throws Exception {
        long id = upload("owner", "문서.docx", "docx 내용");
        String body = mvc.perform(as("owner", get("/api/file/onlyoffice/config").param("fileId", "" + id)))
                .andReturn().getResponse().getContentAsString();
        URI url = URI.create(json.readTree(body).get("document").get("url").asText());

        byte[] content = mvc.perform(get(url.getPath() + "?" + url.getQuery()))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray();
        assertThat(new String(content, StandardCharsets.UTF_8)).isEqualTo("docx 내용");

        mvc.perform(get(url.getPath() + "?" + url.getQuery().replaceAll("sig=.*", "sig=wrong")))
                .andExpect(status().isForbidden());
        mvc.perform(get(url.getPath() + "?" + url.getQuery().replaceAll("versionId=\\d+", "versionId=99999")))
                .andExpect(status().isForbidden());
    }

    @Test
    void 저장_콜백을_받으면_웹_편집_버전이_추가된다() throws Exception {
        long id = upload("owner", "문서.docx", "원래 내용");
        String downloadUrl = "http://127.0.0.1:" + fakeDocumentServer.getAddress().getPort() + "/cache/output.docx";

        mvc.perform(post("/api/file/onlyoffice/callback").param("fileId", "" + id)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(callbackBody("f" + id + "-v1", 2, downloadUrl, JWT_SECRET)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.error").value(0));

        assertThat(download("owner", id, null)).isEqualTo(new String(EDITED, StandardCharsets.UTF_8));
        mvc.perform(as("owner", get("/api/file/files/{id}/versions", id)))
                .andExpect(jsonPath("$[0].versionNo").value(2))
                .andExpect(jsonPath("$[0].source").value("WEB_EDIT"))
                .andExpect(jsonPath("$[0].createdBy").value("editor01"));
        assertThat(download("owner", id, 1)).isEqualTo("원래 내용");
    }

    @Test
    void 위조된_콜백은_거부한다() throws Exception {
        long id = upload("owner", "문서.docx", "원래 내용");
        long other = upload("owner", "다른문서.docx", "다른 내용");
        String downloadUrl = "http://127.0.0.1:" + fakeDocumentServer.getAddress().getPort() + "/cache/output.docx";

        // 1) 서명 키가 다름
        mvc.perform(post("/api/file/onlyoffice/callback").param("fileId", "" + id)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(callbackBody("f" + id + "-v1", 2, downloadUrl, "wrong-secret")))
                .andExpect(jsonPath("$.error").value(1));
        // 2) 토큰 없음
        mvc.perform(post("/api/file/onlyoffice/callback").param("fileId", "" + id)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":2,\"key\":\"f" + id + "-v1\",\"url\":\"" + downloadUrl + "\"}"))
                .andExpect(jsonPath("$.error").value(1));
        // 3) 다른 파일의 key 로 서명된 콜백을 이 파일 주소로 보냄
        mvc.perform(post("/api/file/onlyoffice/callback").param("fileId", "" + id)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(callbackBody("f" + other + "-v1", 2, downloadUrl, JWT_SECRET)))
                .andExpect(jsonPath("$.error").value(1));
        // 4) 우리 ONLYOFFICE 가 아닌 주소에서 받아오라고 함
        mvc.perform(post("/api/file/onlyoffice/callback").param("fileId", "" + id)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(callbackBody("f" + id + "-v1", 2, "http://evil.example.com/x.docx", JWT_SECRET)))
                .andExpect(jsonPath("$.error").value(1));

        assertThat(download("owner", id, null)).isEqualTo("원래 내용");
    }

    String callbackBody(String key, int status, String url, String secret) throws Exception {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("key", key);
        payload.put("status", status);
        payload.put("url", url);
        payload.put("users", List.of("editor01"));
        Map<String, Object> body = new LinkedHashMap<>(payload);
        body.put("token", JwtHs256.sign(payload, secret));
        return json.writeValueAsString(body);
    }
}
