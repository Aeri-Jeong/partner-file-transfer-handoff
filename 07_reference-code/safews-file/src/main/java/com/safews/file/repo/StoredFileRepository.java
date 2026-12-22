package com.safews.file.repo;

import com.safews.file.domain.StoredFile;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface StoredFileRepository extends JpaRepository<StoredFile, Long> {

    /** 내가 소유했거나 공유받은 파일 (삭제된 파일 제외). */
    @Query("""
            select f from StoredFile f
            where f.status <> com.safews.file.domain.FileStatus.DELETED
              and (f.ownerId = :userId
                   or f.id in (select p.fileId from FilePermission p
                               where p.userId = :userId and p.active = true and p.canView = true))
            order by f.updatedAt desc
            """)
    List<StoredFile> findVisibleTo(String userId);
}
