package com.safews.file.domain;

import jakarta.persistence.*;

/** 파일을 공유받은 사용자의 권한. 소유자는 이 표에 없어도 모든 권한을 가진다. */
@Entity
@Table(name = "sf_file_permission",
        uniqueConstraints = @UniqueConstraint(name = "uk_file_user", columnNames = {"fileId", "userId"}))
public class FilePermission {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Long fileId;

    @Column(nullable = false, length = 100)
    private String userId;

    private boolean canView;
    private boolean canEdit;
    private boolean canDownload;
    /** 이전 버전을 보고 받을 수 있는지 */
    private boolean canViewHistory;
    /** 검사 통과 전에는 false 로 두었다가 통과 후 켠다 */
    private boolean active = true;

    protected FilePermission() {}

    public FilePermission(Long fileId, String userId) {
        this.fileId = fileId;
        this.userId = userId;
    }

    public void update(boolean canView, boolean canEdit, boolean canDownload, boolean canViewHistory) {
        this.canView = canView;
        this.canEdit = canEdit;
        this.canDownload = canDownload;
        this.canViewHistory = canViewHistory;
    }

    public Long getFileId() { return fileId; }
    public String getUserId() { return userId; }
    public boolean isCanView() { return canView; }
    public boolean isCanEdit() { return canEdit; }
    public boolean isCanDownload() { return canDownload; }
    public boolean isCanViewHistory() { return canViewHistory; }
    public boolean isActive() { return active; }
}
