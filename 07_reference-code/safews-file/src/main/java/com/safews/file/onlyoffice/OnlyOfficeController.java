package com.safews.file.onlyoffice;

import com.safews.file.audit.AuditService;
import com.safews.file.auth.CurrentUser;
import com.safews.file.config.AppProperties;
import com.safews.file.domain.FileVersion;
import com.safews.file.domain.VersionStatus;
import com.safews.file.service.FileService;
import com.safews.file.web.ApiException;
import com.safews.file.web.FileController;
import jakarta.servlet.http.HttpServletRequest;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * ONLYOFFICE 연동 API.
 *
 *  GET  /api/file/onlyoffice/config    화면이 편집기를 띄울 때 호출 (사용자 권한 검사)
 *  GET  /api/file/onlyoffice/content   ONLYOFFICE 가 파일을 받아갈 때 호출 (서명된 주소 검사)
 *  POST /api/file/onlyoffice/callback  ONLYOFFICE 가 편집 상태·저장을 알릴 때 호출 (JWT 검사)
 *
 * content 와 callback 은 사용자 로그인 없이 ONLYOFFICE 서버가 부른다.
 * Gateway 에서 이 두 경로는 클러스터 안에서만 접근되도록 막는 것이 좋다.
 */
@RestController
@RequestMapping("/api/file/onlyoffice")
public class OnlyOfficeController {

    private static final Logger log = LoggerFactory.getLogger(OnlyOfficeController.class);

    private final EditorConfigService configService;
    private final SignedUrlService signedUrls;
    private final FileService fileService;
    private final AuditService audit;
    private final AppProperties props;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public OnlyOfficeController(EditorConfigService configService, SignedUrlService signedUrls,
                                FileService fileService, AuditService audit, AppProperties props) {
        this.configService = configService;
        this.signedUrls = signedUrls;
        this.fileService = fileService;
        this.audit = audit;
        this.props = props;
    }

    /** 화면이 api.js 를 불러올 주소. */
    @GetMapping("/settings")
    public Map<String, String> settings() {
        return Map.of("documentServerUrl", props.onlyoffice().documentServerUrl());
    }

    @GetMapping("/config")
    public Map<String, Object> config(HttpServletRequest request, @RequestParam Long fileId,
                                      @RequestParam(defaultValue = "view") String mode,
                                      @RequestParam(required = false) Integer versionNo) {
        return configService.build(CurrentUser.from(request), fileId, "edit".equals(mode), versionNo);
    }

    @GetMapping("/content")
    public ResponseEntity<InputStreamResource> content(HttpServletRequest request, @RequestParam Long versionId,
                                                       @RequestParam long exp, @RequestParam String sig) {
        if (!signedUrls.isValid(versionId, exp, sig)) {
            throw ApiException.forbidden();
        }
        FileService.Download d = fileService.openForDocumentServer(versionId);
        audit.record("onlyoffice", request.getRemoteAddr(), "ONLYOFFICE_FETCH", d.file().getId(),
                d.version().getVersionNo(), "SUCCESS", null);
        return FileController.toResponse(d);
    }

    /**
     * 저장 콜백. status 값: 1 편집 중, 2 편집 끝(저장 필요), 3 저장 오류, 4 변경 없이 닫힘, 6 강제 저장, 7 강제 저장 오류.
     * 응답은 반드시 {"error":0}. 다른 값이면 ONLYOFFICE 가 저장 실패로 보고 사용자에게 오류를 띄운다.
     */
    @PostMapping("/callback")
    public Map<String, Object> callback(HttpServletRequest request, @RequestParam Long fileId,
                                        @RequestBody Map<String, Object> body,
                                        @RequestHeader(value = "Authorization", required = false) String authorization) {
        Map<String, Object> payload;
        try {
            payload = verifiedPayload(body, authorization);
        } catch (IllegalArgumentException e) {
            log.warn("ONLYOFFICE 콜백 JWT 검증 실패: fileId={} {}", fileId, e.getMessage());
            audit.record("onlyoffice", request.getRemoteAddr(), "ONLYOFFICE_CALLBACK", fileId, null, "DENIED",
                    "JWT 검증 실패");
            return Map.of("error", 1);
        }

        int status = ((Number) payload.getOrDefault("status", 0)).intValue();
        String key = (String) payload.get("key");
        if (!fileId.equals(EditorConfigService.fileIdFromKey(key))) {
            // 주소의 fileId 와 서명된 key 가 가리키는 파일이 다르면 거부한다.
            audit.record("onlyoffice", request.getRemoteAddr(), "ONLYOFFICE_CALLBACK", fileId, null, "DENIED",
                    "key 불일치: " + key);
            return Map.of("error", 1);
        }
        if (status != 2 && status != 6) {
            return Map.of("error", 0);
        }

        try {
            String editor = firstUser(payload);
            URI downloadUri = toInternalUri((String) payload.get("url"));
            HttpResponse<InputStream> response = http.send(
                    HttpRequest.newBuilder(downloadUri).timeout(Duration.ofSeconds(60)).GET().build(),
                    HttpResponse.BodyHandlers.ofInputStream());
            if (response.statusCode() != 200) {
                throw new IllegalStateException("편집 결과를 받지 못했습니다. HTTP " + response.statusCode());
            }
            try (InputStream in = response.body()) {
                FileVersion v = fileService.addWebEditVersion(fileId, editor, request.getRemoteAddr(), in,
                        props.scan().onWebEdit());
                if (v.getStatus() == VersionStatus.REJECTED) {
                    // 반려되어도 ONLYOFFICE 에는 성공으로 답한다(재시도해도 결과가 같다). 반려 알림은 별도로 보낸다.
                    log.info("웹 편집 저장분이 보안검사에서 반려됨: fileId={} v{}", fileId, v.getVersionNo());
                }
            }
            return Map.of("error", 0);
        } catch (Exception e) {
            log.error("ONLYOFFICE 콜백 처리 실패: fileId={}", fileId, e);
            audit.record("onlyoffice", request.getRemoteAddr(), "ONLYOFFICE_CALLBACK", fileId, null, "FAILED",
                    e.getClass().getSimpleName());
            return Map.of("error", 1);
        }
    }

    /**
     * 콜백이 ONLYOFFICE 가 보낸 것인지 JWT 로 확인한다.
     * ONLYOFFICE 설정에 따라 토큰이 본문(token)에 오거나 Authorization 헤더에 온다. 둘 다 지원한다.
     */
    @SuppressWarnings("unchecked")
    private Map<String, Object> verifiedPayload(Map<String, Object> body, String authorization) {
        String secret = props.onlyoffice().jwtSecret();
        if (body.get("token") instanceof String token) {
            return JwtHs256.verify(token, secret);
        }
        if (authorization != null && authorization.startsWith("Bearer ")) {
            Map<String, Object> claims = JwtHs256.verify(authorization.substring(7), secret);
            if (claims.get("payload") instanceof Map<?, ?> inner) {
                return (Map<String, Object>) inner;
            }
        }
        throw new IllegalArgumentException("토큰이 없습니다.");
    }

    /**
     * 편집 결과를 받을 주소가 우리 ONLYOFFICE 서버인지 확인한다(다른 서버로 요청을 보내게 하는 공격 차단).
     * 그다음 주소의 서버 부분을 내부 접속 주소로 바꾼다.
     */
    private URI toInternalUri(String url) {
        if (url == null) {
            throw new IllegalArgumentException("url 이 없습니다.");
        }
        URI given = URI.create(url);
        URI publicBase = URI.create(props.onlyoffice().documentServerUrl());
        URI internalBase = URI.create(props.onlyoffice().effectiveInternalUrl());
        boolean known = sameServer(given, publicBase) || sameServer(given, internalBase);
        if (!known) {
            throw new IllegalArgumentException("허용하지 않는 주소입니다: " + given.getHost());
        }
        String base = internalBase.toString().replaceAll("/+$", "");
        return URI.create(base + given.getRawPath() + (given.getRawQuery() != null ? "?" + given.getRawQuery() : ""));
    }

    private static boolean sameServer(URI a, URI b) {
        return a.getHost() != null && a.getHost().equalsIgnoreCase(b.getHost()) && port(a) == port(b);
    }

    private static int port(URI u) {
        if (u.getPort() != -1) return u.getPort();
        return "https".equalsIgnoreCase(u.getScheme()) ? 443 : 80;
    }

    private static String firstUser(Map<String, Object> payload) {
        if (payload.get("users") instanceof List<?> users && !users.isEmpty()) {
            return String.valueOf(users.get(0));
        }
        if (payload.get("actions") instanceof List<?> actions && !actions.isEmpty()
                && actions.get(0) instanceof Map<?, ?> a && a.get("userid") != null) {
            return String.valueOf(a.get("userid"));
        }
        return "onlyoffice";
    }
}
