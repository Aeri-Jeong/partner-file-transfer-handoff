package com.safews.file.domain;

public enum VersionStatus {
    /** 검사 대기 저장소에 있음. 누구도 열람 불가 */
    PENDING_SCAN,
    /** 검사 통과. 파일 저장소에 있음 */
    ACTIVE,
    /** 검사 반려. 격리 저장소에 있음 */
    REJECTED,
    /** 파일 삭제로 격리 저장소로 옮겨짐 */
    QUARANTINED
}
