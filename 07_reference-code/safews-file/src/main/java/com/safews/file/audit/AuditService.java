package com.safews.file.audit;

import com.safews.file.domain.AuditLog;
import com.safews.file.repo.AuditLogRepository;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * 감사 로그 기록.
 *
 * - 업무 처리가 실패(롤백)해도 로그는 남도록 별도 트랜잭션으로 저장한다.
 * - 각 기록은 직전 기록의 hash 를 포함해 hash 를 만든다. 중간 기록을 고치거나 지우면 verifyChain() 이 실패한다.
 * - 참고 코드는 서버 1대 기준(메모리 잠금)이다. 서버가 여러 대면 DB 잠금이나 전용 로그 저장소가 필요하다.
 */
@Service
public class AuditService {

    private static final String GENESIS = "0".repeat(64);

    private final AuditLogRepository repo;
    private final TransactionTemplate newTx;
    private final ReentrantLock lock = new ReentrantLock();

    public AuditService(AuditLogRepository repo, PlatformTransactionManager txManager) {
        this.repo = repo;
        this.newTx = new TransactionTemplate(txManager);
        this.newTx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    public void record(String userId, String ip, String action, Long fileId, Integer versionNo,
                       String result, String detail) {
        lock.lock();
        try {
            newTx.executeWithoutResult(status -> {
                String prev = repo.findTopByOrderByIdDesc().map(AuditLog::getHash).orElse(GENESIS);
                Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
                String hash = hash(prev, now, userId, ip, action, fileId, versionNo, result, detail);
                repo.save(new AuditLog(now, userId, ip, action, fileId, versionNo, result, detail, prev, hash));
            });
        } finally {
            lock.unlock();
        }
    }

    /** 처음부터 끝까지 hash 를 다시 계산해 위변조가 없는지 확인한다. */
    public boolean verifyChain() {
        String prev = GENESIS;
        List<AuditLog> all = repo.findAllByOrderByIdAsc();
        for (AuditLog log : all) {
            String expected = hash(prev, log.getOccurredAt().truncatedTo(ChronoUnit.MILLIS), log.getUserId(),
                    log.getIp(), log.getAction(), log.getFileId(), log.getVersionNo(), log.getResult(), log.getDetail());
            if (!log.getPrevHash().equals(prev) || !log.getHash().equals(expected)) {
                return false;
            }
            prev = log.getHash();
        }
        return true;
    }

    private static String hash(String prev, Instant at, String userId, String ip, String action, Long fileId,
                               Integer versionNo, String result, String detail) {
        String line = String.join("|", prev, String.valueOf(at.toEpochMilli()), userId, String.valueOf(ip), action,
                String.valueOf(fileId), String.valueOf(versionNo), result, String.valueOf(detail));
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(line.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
