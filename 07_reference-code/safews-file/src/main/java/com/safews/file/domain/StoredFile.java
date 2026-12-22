package com.safews.file.domain;

import jakarta.persistence.*;
import java.time.Instant;

/** 문서 하나. 내용은 FileVersion 에 버전별로 쌓인다. */
@Entity
@Table(name = "sf_file")
public class StoredFile {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 255)
    private String name;

    @Column(nullable = false, length = 100)
    private String ownerId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private FileStatus status = FileStatus.PENDING;

    /** 지금 사용자에게 보이는 버전 번호. 검사를 통과한 버전만 가리킨다. */
    private Integer currentVersionNo;

    /** 마지막으로 발급한 버전 번호. 반려된 버전도 번호를 차지한다. */
    @Column(nullable = false)
    private int lastVersionNo = 0;

    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    @Column(nullable = false)
    private Instant updatedAt = Instant.now();

    /** 동시에 새 버전을 올릴 때 한쪽을 실패시키기 위한 잠금 번호. */
    @Version
    private long rowVersion;

    protected StoredFile() {}

    public StoredFile(String name, String ownerId) {
        this.name = name;
        this.ownerId = ownerId;
    }

    /** 다음 버전 번호를 발급한다. */
    public int allocateVersionNo() {
        this.updatedAt = Instant.now();
        return ++lastVersionNo;
    }

    public void activate(int versionNo) {
        this.currentVersionNo = versionNo;
        this.status = FileStatus.ACTIVE;
        this.updatedAt = Instant.now();
    }

    public void markRejectedIfNoActiveVersion() {
        if (currentVersionNo == null) {
            this.status = FileStatus.REJECTED;
        }
        this.updatedAt = Instant.now();
    }

    public void markDeleted() {
        this.status = FileStatus.DELETED;
        this.updatedAt = Instant.now();
    }

    public Long getId() { return id; }
    public String getName() { return name; }
    public String getOwnerId() { return ownerId; }
    public FileStatus getStatus() { return status; }
    public Integer getCurrentVersionNo() { return currentVersionNo; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
