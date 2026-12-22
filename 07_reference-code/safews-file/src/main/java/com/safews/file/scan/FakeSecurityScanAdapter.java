package com.safews.file.scan;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.springframework.stereotype.Component;

/**
 * 개발용 가짜 보안모듈. 실제 보안모듈 연동 전까지 사용한다.
 * 내용에 "SECRET-BLOCK" 문자열이 있으면 반려한다 (반려 흐름을 시험하기 위한 규칙).
 */
@Component
public class FakeSecurityScanAdapter implements SecurityScanAdapter {

    public static final String BLOCK_MARKER = "SECRET-BLOCK";

    @Override
    public ScanResult scan(String fileName, InputStream content) {
        try (content) {
            String text = new String(content.readAllBytes(), StandardCharsets.ISO_8859_1);
            if (text.contains(BLOCK_MARKER)) {
                return ScanResult.fail("차단 문자열이 포함되어 있습니다.", "fake-1");
            }
            return ScanResult.pass("fake-1");
        } catch (IOException e) {
            throw new IllegalStateException("검사 중 파일을 읽지 못했습니다.", e);
        }
    }
}
