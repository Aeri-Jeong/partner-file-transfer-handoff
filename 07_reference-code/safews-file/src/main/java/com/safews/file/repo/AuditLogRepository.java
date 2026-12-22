package com.safews.file.repo;

import com.safews.file.domain.AuditLog;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditLogRepository extends JpaRepository<AuditLog, Long> {
    Optional<AuditLog> findTopByOrderByIdDesc();
    List<AuditLog> findByFileIdOrderByIdAsc(Long fileId);
    List<AuditLog> findAllByOrderByIdAsc();
}
