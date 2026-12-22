package com.safews.file.scan;

import java.io.InputStream;

/**
 * 보안모듈 연동 지점. 호출 방식(API 또는 MCP)이 정해지면 이 인터페이스의 구현만 바꾼다.
 * 구현은 오류·시간 초과를 통과로 처리하면 안 된다(fail-closed). 예외를 던지면 호출 쪽이 반려로 처리한다.
 */
public interface SecurityScanAdapter {

    ScanResult scan(String fileName, InputStream content);

    record ScanResult(boolean pass, String errorMessage, String modelVersion) {
        public static ScanResult pass(String modelVersion) { return new ScanResult(true, null, modelVersion); }
        public static ScanResult fail(String message, String modelVersion) { return new ScanResult(false, message, modelVersion); }
    }
}
