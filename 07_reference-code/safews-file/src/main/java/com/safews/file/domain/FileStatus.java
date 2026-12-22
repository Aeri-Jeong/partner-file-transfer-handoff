package com.safews.file.domain;

public enum FileStatus {
    /** 첫 버전이 검사 중 */
    PENDING,
    /** 정상 */
    ACTIVE,
    /** 첫 버전이 반려되어 열 수 있는 버전이 없음 */
    REJECTED,
    /** 사용자가 삭제함. 화면에서만 사라지고 원본은 격리 보관 */
    DELETED
}
