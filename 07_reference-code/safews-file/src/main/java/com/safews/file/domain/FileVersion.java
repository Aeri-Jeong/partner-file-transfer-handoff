package com.safews.file.domain;

import jakarta.persistence.*;
import java.time.Instant;

/** 파일의 한 버전. 한번 저장한 내용은 바꾸지 않는다. */
@Entity
@Table(name = "sf_file_version",
        uniqueConstraints = @UniqueConstraint(name = "uk_file_version_no", columnNames = {"fileId", "versionNo"}))
public class FileVersion {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Long fileId;

    @Column(nullable = false)
    private int versionNo;

    /** 스토리지 안의 위치. 예: files/12/v3 */
    @Column(nullable = false, length = 500)
    private String storageKey;

    /** 내용의 SHA-256. 검사받은 내용과 나간 내용이 같은지 증명하는 데 쓴다. */
    @Column(nullable = false, length = 64)
    private String sha256;

    @Column(nullable = false)
    private long sizeBytes;

    @Column(nullable = false, length = 100)
    private String createdBy;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private VersionSource source;

    /** source 가 RESTORE 일 때, 어느 버전을 되살렸는지 */
    private Integer restoredFromVersionNo;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private VersionStatus status = VersionStatus.PENDING_SCAN;

    /** 반려 사유 (보안모듈의 errormsg) */
    @Column(length = 1000)
    private String scanMessage;

    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    protected FileVersion() {}

    public FileVersion(Long fileId, int versionNo, String storageKey, String sha256, long sizeBytes,
                       String createdBy, VersionSource source, Integer restoredFromVersionNo) {
        this.fileId = fileId;
        this.versionNo = versionNo;
        this.storageKey = storageKey;
        this.sha256 = sha256;
        this.sizeBytes = sizeBytes;
        this.createdBy = createdBy;
        this.source = source;
        this.restoredFromVersionNo = restoredFromVersionNo;
    }

    public void activate(String newStorageKey) {
        this.status = VersionStatus.ACTIVE;
        this.storageKey = newStorageKey;
    }

    public void reject(String newStorageKey, String message) {
        this.status = VersionStatus.REJECTED;
        this.storageKey = newStorageKey;
        this.scanMessage = message;
    }

    public void quarantine(String newStorageKey) {
        this.status = VersionStatus.QUARANTINED;
        this.storageKey = newStorageKey;
    }

    public Long getId() { return id; }
    public Long getFileId() { return fileId; }
    public int getVersionNo() { return versionNo; }
    public String getStorageKey() { return storageKey; }
    public String getSha256() { return sha256; }
    public long getSizeBytes() { return sizeBytes; }
    public String getCreatedBy() { return createdBy; }
    public VersionSource getSource() { return source; }
    public Integer getRestoredFromVersionNo() { return restoredFromVersionNo; }
    public VersionStatus getStatus() { return status; }
    public String getScanMessage() { return scanMessage; }
    public Instant getCreatedAt() { return createdAt; }
}
