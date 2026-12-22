package com.safews.file.web;

import com.safews.file.auth.CurrentUser;
import com.safews.file.domain.FilePermission;
import com.safews.file.domain.FileVersion;
import com.safews.file.domain.StoredFile;
import com.safews.file.service.FileService;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

/** 파일·버전 API. 주소는 /api/file 아래에 둔다 (Gateway 가 이 경로를 safews-file 로 넘긴다고 가정). */
@RestController
@RequestMapping("/api/file/files")
public class FileController {

    private final FileService fileService;

    public FileController(FileService fileService) {
        this.fileService = fileService;
    }

    public record FileDto(Long id, String name, String ownerId, String status, Integer currentVersionNo,
                          Instant updatedAt) {
        static FileDto of(StoredFile f) {
            return new FileDto(f.getId(), f.getName(), f.getOwnerId(), f.getStatus().name(),
                    f.getCurrentVersionNo(), f.getUpdatedAt());
        }
    }

    public record VersionDto(Long fileId, int versionNo, String status, String source, Integer restoredFromVersionNo,
                             String createdBy, Instant createdAt, long sizeBytes, String sha256, String scanMessage) {
        static VersionDto of(FileVersion v) {
            return new VersionDto(v.getFileId(), v.getVersionNo(), v.getStatus().name(), v.getSource().name(),
                    v.getRestoredFromVersionNo(), v.getCreatedBy(), v.getCreatedAt(), v.getSizeBytes(),
                    v.getSha256(), v.getScanMessage());
        }
    }

    public record ShareRequest(String userId, boolean canView, boolean canEdit, boolean canDownload,
                               boolean canViewHistory) {}

    /** 내가 볼 수 있는 파일 목록 */
    @GetMapping
    public List<FileDto> list(HttpServletRequest request) {
        return fileService.listFiles(CurrentUser.from(request)).stream().map(FileDto::of).toList();
    }

    /** 새 파일 올리기 (v1 생성) */
    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public VersionDto upload(HttpServletRequest request, @RequestParam("file") MultipartFile file) throws IOException {
        return VersionDto.of(fileService.createFile(CurrentUser.from(request), file.getOriginalFilename(),
                file.getInputStream()));
    }

    /** 새 버전 올리기. baseVersionNo 를 보내면 그 사이 다른 사람이 올렸을 때 409 를 받는다. */
    @PostMapping(path = "/{fileId}/versions", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public VersionDto uploadVersion(HttpServletRequest request, @PathVariable Long fileId,
                                    @RequestParam("file") MultipartFile file,
                                    @RequestParam(required = false) Integer baseVersionNo) throws IOException {
        return VersionDto.of(fileService.addVersion(CurrentUser.from(request), fileId, baseVersionNo,
                file.getInputStream()));
    }

    /** 버전 목록 */
    @GetMapping("/{fileId}/versions")
    public List<VersionDto> versions(HttpServletRequest request, @PathVariable Long fileId) {
        return fileService.listVersions(CurrentUser.from(request), fileId).stream().map(VersionDto::of).toList();
    }

    /** 현재 버전 다운로드 */
    @GetMapping("/{fileId}/download")
    public ResponseEntity<InputStreamResource> download(HttpServletRequest request, @PathVariable Long fileId) {
        return toResponse(fileService.download(CurrentUser.from(request), fileId, null));
    }

    /** 특정 버전 다운로드 */
    @GetMapping("/{fileId}/versions/{versionNo}/download")
    public ResponseEntity<InputStreamResource> downloadVersion(HttpServletRequest request, @PathVariable Long fileId,
                                                               @PathVariable int versionNo) {
        return toResponse(fileService.download(CurrentUser.from(request), fileId, versionNo));
    }

    /** 이 버전으로 되돌리기 (새 버전이 만들어진다) */
    @PostMapping("/{fileId}/versions/{versionNo}/restore")
    public VersionDto restore(HttpServletRequest request, @PathVariable Long fileId, @PathVariable int versionNo) {
        return VersionDto.of(fileService.restore(CurrentUser.from(request), fileId, versionNo));
    }

    /** 공유 대상 권한 설정 (소유자만) */
    @PutMapping("/{fileId}/permissions")
    public ShareRequest share(HttpServletRequest request, @PathVariable Long fileId, @RequestBody ShareRequest body) {
        if (body.userId() == null || body.userId().isBlank()) {
            throw ApiException.badRequest("공유 대상이 없습니다.");
        }
        FilePermission p = fileService.share(CurrentUser.from(request), fileId, body.userId().trim(), body.canView(),
                body.canEdit(), body.canDownload(), body.canViewHistory());
        return new ShareRequest(p.getUserId(), p.isCanView(), p.isCanEdit(), p.isCanDownload(), p.isCanViewHistory());
    }

    /** 삭제 (소유자만). 화면에서만 사라지고 원본은 격리 보관된다. */
    @DeleteMapping("/{fileId}")
    public ResponseEntity<Void> delete(HttpServletRequest request, @PathVariable Long fileId) {
        fileService.delete(CurrentUser.from(request), fileId);
        return ResponseEntity.noContent().build();
    }

    public static ResponseEntity<InputStreamResource> toResponse(FileService.Download d) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentDisposition(ContentDisposition.attachment()
                .filename(d.file().getName(), StandardCharsets.UTF_8).build());
        headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
        headers.setContentLength(d.version().getSizeBytes());
        headers.set("X-File-Version", String.valueOf(d.version().getVersionNo()));
        headers.set("X-File-Sha256", d.version().getSha256());
        return ResponseEntity.ok().headers(headers).body(new InputStreamResource(d.content()));
    }
}
