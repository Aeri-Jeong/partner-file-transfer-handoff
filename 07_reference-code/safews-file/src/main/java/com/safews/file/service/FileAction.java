package com.safews.file.service;

/** 권한 판정 단위. ONLYOFFICE 편집 설정의 권한 항목과 대응시키기 쉽도록 나눈다. */
public enum FileAction {
    /** 목록·웹 조회 */
    VIEW,
    /** 새 버전 올리기, 웹 편집, 되돌리기 */
    EDIT,
    /** 파일 내려받기 */
    DOWNLOAD,
    /** 이전 버전 보기·받기 */
    VIEW_HISTORY,
    /** 공유 설정, 삭제 (소유자만) */
    MANAGE
}
