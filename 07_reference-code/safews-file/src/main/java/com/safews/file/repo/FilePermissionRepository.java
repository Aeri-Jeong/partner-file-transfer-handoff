package com.safews.file.repo;

import com.safews.file.domain.FilePermission;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface FilePermissionRepository extends JpaRepository<FilePermission, Long> {
    Optional<FilePermission> findByFileIdAndUserId(Long fileId, String userId);
    List<FilePermission> findByFileId(Long fileId);
}
