package com.safews.file.domain;

import jakarta.persistence.*;
import java.time.Instant;

/** 감사 로그. 추가만 하고 수정·삭제하지 않는다. hash 는 직전 기록의 hash 를 포함해 계산한다. */
@Entity
@Table(name = "sf_audit_log")
public class AuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Instant occurredAt;

    @Column(nullable = false, length = 100)
    private String userId;

    @Column(length = 64)
    private String ip;

    @Column(nullable = false, length = 40)
    private String action;

    private Long fileId;
    private Integer versionNo;

    /** SUCCESS / DENIED / REJECTED / FAILED */
    @Column(nullable = false, length = 20)
    private String result;

    @Column(length = 1000)
    private String detail;

    @Column(nullable = false, length = 64)
    private String prevHash;

    @Column(nullable = false, length = 64)
    private String hash;

    protected AuditLog() {}

    public AuditLog(Instant occurredAt, String userId, String ip, String action, Long fileId, Integer versionNo,
                    String result, String detail, String prevHash, String hash) {
        this.occurredAt = occurredAt;
        this.userId = userId;
        this.ip = ip;
        this.action = action;
        this.fileId = fileId;
        this.versionNo = versionNo;
        this.result = result;
        this.detail = detail;
        this.prevHash = prevHash;
        this.hash = hash;
    }

    public Long getId() { return id; }
    public Instant getOccurredAt() { return occurredAt; }
    public String getUserId() { return userId; }
    public String getIp() { return ip; }
    public String getAction() { return action; }
    public Long getFileId() { return fileId; }
    public Integer getVersionNo() { return versionNo; }
    public String getResult() { return result; }
    public String getDetail() { return detail; }
    public String getPrevHash() { return prevHash; }
    public String getHash() { return hash; }
}
