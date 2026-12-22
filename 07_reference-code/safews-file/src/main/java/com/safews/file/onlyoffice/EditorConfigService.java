package com.safews.file.onlyoffice;

import com.safews.file.audit.AuditService;
import com.safews.file.auth.CurrentUser;
import com.safews.file.config.AppProperties;
import com.safews.file.domain.FileVersion;
import com.safews.file.domain.StoredFile;
import com.safews.file.service.FileAction;
import com.safews.file.service.FileService;
import com.safews.file.service.PermissionService;
import com.safews.file.web.ApiException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * ONLYOFFICE 편집기를 띄울 때 화면에 내려주는 설정을 만든다.
 * 설정 전체를 JWT 로 서명하므로, 화면에서 권한 값을 고쳐도 ONLYOFFICE 가 받아들이지 않는다.
 */
@Service
public class EditorConfigService {

    private static final Set<String> WORD = Set.of("doc", "docx", "odt", "rtf", "txt", "hwp", "hwpx");
    private static final Set<String> CELL = Set.of("xls", "xlsx", "ods", "csv");
    private static final Set<String> SLIDE = Set.of("ppt", "pptx", "odp");
    private static final Set<String> PDF = Set.of("pdf");
    /** 편집 후 원래 형식으로 저장할 수 있는 형식. 그 밖의 형식은 열람만 허용한다. */
    private static final Set<String> EDITABLE = Set.of("docx", "xlsx", "pptx");

    private final FileService fileService;
    private final PermissionService permissionService;
    private final SignedUrlService signedUrls;
    private final AuditService audit;
    private final AppProperties.OnlyOffice props;

    public EditorConfigService(FileService fileService, PermissionService permissionService,
                               SignedUrlService signedUrls, AuditService audit, AppProperties props) {
        this.fileService = fileService;
        this.permissionService = permissionService;
        this.signedUrls = signedUrls;
        this.audit = audit;
        this.props = props.onlyoffice();
    }

    /**
     * @param edit      true 면 편집, false 면 열람 전용
     * @param versionNo null 이면 현재 버전. 이전 버전은 항상 열람 전용이다.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> build(CurrentUser user, Long fileId, boolean edit, Integer versionNo) {
        StoredFile file = fileService.loadFile(fileId);
        if (file.getCurrentVersionNo() == null) {
            throw ApiException.notFound("열 수 있는 버전");
        }
        int target = versionNo != null ? versionNo : file.getCurrentVersionNo();
        boolean isCurrent = target == file.getCurrentVersionNo();

        permissionService.require(user, file, FileAction.VIEW, target);
        if (!isCurrent) {
            permissionService.require(user, file, FileAction.VIEW_HISTORY, target);
        }
        String ext = extension(file.getName());
        String documentType = documentType(ext);
        boolean editMode = edit && isCurrent && EDITABLE.contains(ext);
        if (edit && !editMode) {
            throw ApiException.badRequest("이 파일은 웹 편집을 할 수 없습니다. (이전 버전이거나 지원하지 않는 형식)");
        }
        if (editMode) {
            permissionService.require(user, file, FileAction.EDIT, target);
        }
        boolean canDownload = permissionService.isAllowed(user, file, FileAction.DOWNLOAD);
        FileVersion version = fileService.loadActiveVersion(fileId, target);

        Map<String, Object> permissions = new LinkedHashMap<>();
        permissions.put("edit", editMode);
        permissions.put("download", canDownload);
        permissions.put("print", canDownload);       // 인쇄·복사는 내려받기와 같은 수준의 유출 경로로 본다
        permissions.put("copy", canDownload);
        permissions.put("comment", editMode);
        permissions.put("review", editMode);

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("fileType", ext);
        // key 는 내용이 바뀔 때마다 달라야 한다. 같으면 ONLYOFFICE 가 예전 내용을 캐시에서 연다.
        document.put("key", documentKey(fileId, target));
        document.put("title", file.getName());
        document.put("url", signedUrls.contentUrl(version.getId()));
        document.put("permissions", permissions);

        Map<String, Object> userInfo = new LinkedHashMap<>();
        userInfo.put("id", user.userId());
        userInfo.put("name", user.userId());

        Map<String, Object> editorConfig = new LinkedHashMap<>();
        editorConfig.put("mode", editMode ? "edit" : "view");
        editorConfig.put("lang", "ko");
        editorConfig.put("user", userInfo);
        if (editMode) {
            editorConfig.put("callbackUrl", props.fileServiceUrl() + "/api/file/onlyoffice/callback?fileId=" + fileId);
        }
        Map<String, Object> customization = new LinkedHashMap<>();
        customization.put("forcesave", false);
        customization.put("compactHeader", true);
        editorConfig.put("customization", customization);

        Map<String, Object> config = new LinkedHashMap<>();
        config.put("documentType", documentType);
        config.put("type", "desktop");
        config.put("width", "100%");
        config.put("height", "100%");
        config.put("document", document);
        config.put("editorConfig", editorConfig);
        config.put("token", JwtHs256.sign(config, props.jwtSecret()));

        audit.record(user.userId(), user.ip(), editMode ? "WEB_EDIT_OPEN" : "WEB_VIEW_OPEN", fileId, target,
                "SUCCESS", null);
        return config;
    }

    public static String documentKey(Long fileId, int versionNo) {
        return "f" + fileId + "-v" + versionNo;
    }

    /** key 에서 파일 ID 를 꺼낸다. 콜백이 가리키는 파일이 맞는지 대조할 때 쓴다. */
    public static Long fileIdFromKey(String key) {
        if (key == null || !key.matches("f\\d+-v\\d+")) {
            return null;
        }
        return Long.valueOf(key.substring(1, key.indexOf("-v")));
    }

    private static String extension(String name) {
        int dot = name.lastIndexOf('.');
        return dot < 0 ? "" : name.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    private static String documentType(String ext) {
        if (WORD.contains(ext)) return "word";
        if (CELL.contains(ext)) return "cell";
        if (SLIDE.contains(ext)) return "slide";
        if (PDF.contains(ext)) return "pdf";
        throw ApiException.badRequest("웹에서 열 수 없는 형식입니다: " + ext);
    }
}
