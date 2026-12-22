package com.safews.file.service;

import com.safews.file.audit.AuditService;
import com.safews.file.auth.CurrentUser;
import com.safews.file.domain.FilePermission;
import com.safews.file.domain.FileStatus;
import com.safews.file.domain.FileVersion;
import com.safews.file.domain.StoredFile;
import com.safews.file.domain.VersionSource;
import com.safews.file.domain.VersionStatus;
import com.safews.file.repo.FilePermissionRepository;
import com.safews.file.repo.FileVersionRepository;
import com.safews.file.repo.StoredFileRepository;
import com.safews.file.scan.SecurityScanAdapter;
import com.safews.file.scan.SecurityScanAdapter.ScanResult;
import com.safews.file.storage.FileStorage;
import com.safews.file.storage.FileStorage.StoredObject;
import com.safews.file.web.ApiException;
import java.io.InputStream;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 파일과 버전 관리의 핵심 로직.
 *
 * 원칙
 *  1. 파일을 덮어쓰지 않는다. 올릴 때마다 새 버전을 추가한다.
 *  2. 새 버전은 보안검사를 통과해야 "현재 버전"이 된다. 반려되면 격리하고 직전 버전을 유지한다.
 *  3. 되돌리기는 옛 버전을 지우지 않고, 그 내용을 복사한 새 버전을 만든다.
 *  4. 모든 행위(성공·거부·반려)를 감사 로그에 남긴다.
 *
 * 참고 코드의 단순화
 *  - 보안검사를 업로드 요청 안에서 바로 호출한다. 실제로는 검사 대기열에 넣고 비동기로 처리한다.
 *  - 스토리지 이동은 DB 트랜잭션과 함께 되돌려지지 않는다. 실제로는 실패 시 정리 작업(보정 배치)이 필요하다.
 */
@Service
public class FileService {

    private final StoredFileRepository files;
    private final FileVersionRepository versions;
    private final FilePermissionRepository permissions;
    private final FileStorage storage;
    private final SecurityScanAdapter scanner;
    private final PermissionService permissionService;
    private final AuditService audit;

    public FileService(StoredFileRepository files, FileVersionRepository versions,
                       FilePermissionRepository permissions, FileStorage storage, SecurityScanAdapter scanner,
                       PermissionService permissionService, AuditService audit) {
        this.files = files;
        this.versions = versions;
        this.permissions = permissions;
        this.storage = storage;
        this.scanner = scanner;
        this.permissionService = permissionService;
        this.audit = audit;
    }

    // ------------------------------------------------------------------ 조회

    @Transactional(readOnly = true)
    public List<StoredFile> listFiles(CurrentUser user) {
        return files.findVisibleTo(user.userId());
    }

    @Transactional(readOnly = true)
    public StoredFile getFile(CurrentUser user, Long fileId) {
        StoredFile file = loadFile(fileId);
        permissionService.require(user, file, FileAction.VIEW, null);
        return file;
    }

    /** 버전 목록. 이전 버전 열람 권한이 없으면 현재 버전만 돌려준다. */
    @Transactional(readOnly = true)
    public List<FileVersion> listVersions(CurrentUser user, Long fileId) {
        StoredFile file = loadFile(fileId);
        permissionService.require(user, file, FileAction.VIEW, null);
        List<FileVersion> all = versions.findByFileIdOrderByVersionNoDesc(fileId);
        if (permissionService.isAllowed(user, file, FileAction.VIEW_HISTORY)) {
            return all;
        }
        return all.stream()
                .filter(v -> file.getCurrentVersionNo() != null && v.getVersionNo() == file.getCurrentVersionNo())
                .toList();
    }

    // ------------------------------------------------------------------ 업로드

    /** 새 파일 올리기. 첫 버전(v1)이 만들어진다. */
    @Transactional
    public FileVersion createFile(CurrentUser user, String fileName, InputStream content) {
        if (fileName == null || fileName.isBlank()) {
            throw ApiException.badRequest("파일 이름이 없습니다.");
        }
        StoredFile file = files.save(new StoredFile(sanitizeName(fileName), user.userId()));
        return addVersionInternal(file, user.userId(), user.ip(), content, VersionSource.UPLOAD, null, true);
    }

    /**
     * 기존 파일에 새 버전 올리기.
     *
     * @param baseVersionNo 사용자가 내려받아 고친 버전 번호. 그 사이 다른 사람이 새 버전을 올렸으면 409 로 알려준다.
     *                      null 이면 검사하지 않는다.
     */
    @Transactional
    public FileVersion addVersion(CurrentUser user, Long fileId, Integer baseVersionNo, InputStream content) {
        StoredFile file = loadFile(fileId);
        permissionService.require(user, file, FileAction.EDIT, null);
        if (baseVersionNo != null && !baseVersionNo.equals(file.getCurrentVersionNo())) {
            throw ApiException.conflict("VERSION_CONFLICT",
                    "다른 사용자가 새 버전(v" + file.getCurrentVersionNo() + ")을 올렸습니다. 최신 버전을 확인한 뒤 다시 올리세요.");
        }
        return addVersionInternal(file, user.userId(), user.ip(), content, VersionSource.UPLOAD, null, true);
    }

    /**
     * ONLYOFFICE 웹 편집 결과를 새 버전으로 저장한다.
     * 권한은 편집 설정을 발급할 때 이미 확인했으므로 여기서는 다시 묻지 않는다.
     */
    @Transactional
    public FileVersion addWebEditVersion(Long fileId, String editorUserId, String ip, InputStream content, boolean scan) {
        StoredFile file = loadFile(fileId);
        return addVersionInternal(file, editorUserId, ip, content, VersionSource.WEB_EDIT, null, scan);
    }

    /** 이전 버전으로 되돌리기: 옛 버전의 내용을 복사한 새 버전을 만든다. */
    @Transactional
    public FileVersion restore(CurrentUser user, Long fileId, int versionNo) {
        StoredFile file = loadFile(fileId);
        permissionService.require(user, file, FileAction.EDIT, versionNo);
        permissionService.require(user, file, FileAction.VIEW_HISTORY, versionNo);
        FileVersion source = loadActiveVersion(fileId, versionNo);
        if (file.getCurrentVersionNo() != null && file.getCurrentVersionNo() == versionNo) {
            throw ApiException.badRequest("이미 현재 버전입니다.");
        }
        return addVersionInternal(file, user.userId(), user.ip(), storage.open(source.getStorageKey()),
                VersionSource.RESTORE, versionNo, true);
    }

    private FileVersion addVersionInternal(StoredFile file, String userId, String ip, InputStream content,
                                           VersionSource source, Integer restoredFrom, boolean scan) {
        if (file.getStatus() == FileStatus.DELETED) {
            throw ApiException.notFound("파일");
        }
        int versionNo = file.allocateVersionNo();
        Long fileId = file.getId();

        // 1) 검사가 끝나기 전에는 검사 대기 저장소에만 둔다.
        String pendingKey = "pending/" + fileId + "/" + UUID.randomUUID();
        StoredObject stored = storage.save(pendingKey, content);
        FileVersion version = versions.save(new FileVersion(fileId, versionNo, pendingKey, stored.sha256(),
                stored.sizeBytes(), userId, source, restoredFrom));

        // 2) 보안검사. 오류가 나면 통과로 보지 않는다(fail-closed).
        ScanResult result = scan ? scanSafely(file.getName(), pendingKey) : ScanResult.pass("skipped");

        // 3) 통과: 파일 저장소로 옮기고 현재 버전으로 지정. 반려: 격리 저장소로 옮기고 직전 버전 유지.
        String action = "VERSION_" + source.name();
        if (result.pass()) {
            String key = "files/" + fileId + "/v" + versionNo;
            storage.move(pendingKey, key);
            version.activate(key);
            file.activate(versionNo);
            audit.record(userId, ip, action, fileId, versionNo, "SUCCESS", "sha256=" + stored.sha256());
        } else {
            String key = "quarantine/" + fileId + "/v" + versionNo;
            storage.move(pendingKey, key);
            version.reject(key, result.errorMessage());
            file.markRejectedIfNoActiveVersion();
            audit.record(userId, ip, action, fileId, versionNo, "REJECTED", result.errorMessage());
        }
        files.saveAndFlush(file);   // 동시 업로드 충돌(@Version)을 여기서 확인한다
        return version;
    }

    private ScanResult scanSafely(String fileName, String storageKey) {
        try {
            return scanner.scan(fileName, storage.open(storageKey));
        } catch (RuntimeException e) {
            return ScanResult.fail("보안검사를 완료하지 못했습니다.", null);
        }
    }

    // ------------------------------------------------------------------ 다운로드

    public record Download(StoredFile file, FileVersion version, InputStream content) {}

    /**
     * 다운로드. versionNo 가 null 이면 현재 버전, 값이 있으면 그 버전.
     * 현재 버전이 아닌 버전은 이전 버전 열람 권한(VIEW_HISTORY)도 있어야 한다.
     */
    @Transactional(readOnly = true)
    public Download download(CurrentUser user, Long fileId, Integer versionNo) {
        StoredFile file = loadFile(fileId);
        if (file.getCurrentVersionNo() == null) {
            throw ApiException.notFound("받을 수 있는 버전");
        }
        int target = versionNo != null ? versionNo : file.getCurrentVersionNo();
        permissionService.require(user, file, FileAction.DOWNLOAD, target);
        if (target != file.getCurrentVersionNo()) {
            permissionService.require(user, file, FileAction.VIEW_HISTORY, target);
        }
        FileVersion version = loadActiveVersion(fileId, target);
        audit.record(user.userId(), user.ip(), "DOWNLOAD", fileId, target, "SUCCESS", "sha256=" + version.getSha256());
        return new Download(file, version, storage.open(version.getStorageKey()));
    }

    /** 권한 검사 없이 버전 내용을 연다. 서명된 주소를 검증한 ONLYOFFICE 요청 전용. */
    @Transactional(readOnly = true)
    public Download openForDocumentServer(Long versionId) {
        FileVersion version = versions.findById(versionId).orElseThrow(() -> ApiException.notFound("버전"));
        if (version.getStatus() != VersionStatus.ACTIVE) {
            throw ApiException.notFound("버전");
        }
        StoredFile file = loadFile(version.getFileId());
        return new Download(file, version, storage.open(version.getStorageKey()));
    }

    // ------------------------------------------------------------------ 공유 · 삭제

    /** 공유 대상의 권한을 정한다. 소유자만 가능. */
    @Transactional
    public FilePermission share(CurrentUser user, Long fileId, String targetUserId, boolean canView, boolean canEdit,
                                boolean canDownload, boolean canViewHistory) {
        StoredFile file = loadFile(fileId);
        permissionService.require(user, file, FileAction.MANAGE, null);
        FilePermission p = permissions.findByFileIdAndUserId(fileId, targetUserId)
                .orElseGet(() -> new FilePermission(fileId, targetUserId));
        p.update(canView, canEdit, canDownload, canViewHistory);
        permissions.save(p);
        audit.record(user.userId(), user.ip(), "SHARE", fileId, null, "SUCCESS",
                "target=" + targetUserId + " view=" + canView + " edit=" + canEdit
                        + " download=" + canDownload + " history=" + canViewHistory);
        return p;
    }

    /** 삭제: 화면에서만 사라진다. 모든 버전을 격리 저장소로 옮기고 기록은 남긴다. */
    @Transactional
    public void delete(CurrentUser user, Long fileId) {
        StoredFile file = loadFile(fileId);
        permissionService.require(user, file, FileAction.MANAGE, null);
        for (FileVersion v : versions.findByFileIdOrderByVersionNoDesc(fileId)) {
            if (v.getStatus() == VersionStatus.ACTIVE) {
                String key = "quarantine/" + fileId + "/v" + v.getVersionNo();
                storage.move(v.getStorageKey(), key);
                v.quarantine(key);
            }
        }
        file.markDeleted();
        audit.record(user.userId(), user.ip(), "DELETE", fileId, null, "SUCCESS", null);
    }

    // ------------------------------------------------------------------ 내부

    public StoredFile loadFile(Long fileId) {
        StoredFile file = files.findById(fileId).orElseThrow(() -> ApiException.notFound("파일"));
        if (file.getStatus() == FileStatus.DELETED) {
            throw ApiException.notFound("파일");
        }
        return file;
    }

    public FileVersion loadActiveVersion(Long fileId, int versionNo) {
        FileVersion v = versions.findByFileIdAndVersionNo(fileId, versionNo)
                .orElseThrow(() -> ApiException.notFound("버전"));
        if (v.getStatus() != VersionStatus.ACTIVE) {
            // 검사 중이거나 반려·격리된 버전은 없는 것처럼 응답한다.
            throw ApiException.notFound("버전");
        }
        return v;
    }

    /** 경로 문자를 제거해 파일 이름만 남긴다. */
    private static String sanitizeName(String name) {
        String n = name.replace('\\', '/');
        n = n.substring(n.lastIndexOf('/') + 1).trim();
        if (n.isEmpty() || n.equals(".") || n.equals("..")) {
            throw ApiException.badRequest("파일 이름이 올바르지 않습니다.");
        }
        return n.length() > 255 ? n.substring(n.length() - 255) : n;
    }
}
