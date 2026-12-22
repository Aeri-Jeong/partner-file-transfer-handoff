package com.safews.file.service;

import com.safews.file.audit.AuditService;
import com.safews.file.auth.CurrentUser;
import com.safews.file.domain.FilePermission;
import com.safews.file.domain.StoredFile;
import com.safews.file.repo.FilePermissionRepository;
import com.safews.file.web.ApiException;
import org.springframework.stereotype.Service;

/**
 * 권한 판정. 모든 요청은 화면에서 버튼을 숨겼더라도 여기서 다시 검사한다.
 *
 * 참고 코드는 "파일 권한"만 다룬다. 인수인계 문서의 권한 3겹 중 나머지 둘
 * (사용자 유형: 임직원/협력사, 관리 권한: 시스템관리/보안감사)과 접속 IP 검사는 여기에 추가한다.
 */
@Service
public class PermissionService {

    private final FilePermissionRepository permissions;
    private final AuditService audit;

    public PermissionService(FilePermissionRepository permissions, AuditService audit) {
        this.permissions = permissions;
        this.audit = audit;
    }

    public boolean isAllowed(CurrentUser user, StoredFile file, FileAction action) {
        if (file.getOwnerId().equals(user.userId())) {
            return true;
        }
        if (action == FileAction.MANAGE) {
            return false;
        }
        FilePermission p = permissions.findByFileIdAndUserId(file.getId(), user.userId()).orElse(null);
        if (p == null || !p.isActive()) {
            return false;
        }
        return switch (action) {
            case VIEW -> p.isCanView();
            case EDIT -> p.isCanEdit();
            case DOWNLOAD -> p.isCanDownload();
            case VIEW_HISTORY -> p.isCanViewHistory();
            case MANAGE -> false;
        };
    }

    /** 권한이 없으면 거부 사실을 감사 로그에 남기고 403 을 던진다. */
    public void require(CurrentUser user, StoredFile file, FileAction action, Integer versionNo) {
        if (!isAllowed(user, file, action)) {
            audit.record(user.userId(), user.ip(), action.name(), file.getId(), versionNo, "DENIED", null);
            throw ApiException.forbidden();
        }
    }
}
