package com.safews.file.repo;

import com.safews.file.domain.FileVersion;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface FileVersionRepository extends JpaRepository<FileVersion, Long> {
    List<FileVersion> findByFileIdOrderByVersionNoDesc(Long fileId);
    Optional<FileVersion> findByFileIdAndVersionNo(Long fileId, int versionNo);
}
