package pft.workshop;

import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import pft.Props;
import pft.common.Http;
import pft.common.Seal;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/** 검사실이 바깥 시스템(보안모듈, NASCA)과 만나는 어댑터. */
public final class Adapters {
    private Adapters() {}

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(Adapters.class);

    public record ScanResult(boolean pass, String reason, String engine) {}

    /**
     * 보안모듈 어댑터. 호출 방식(API, MCP)이 바뀌어도 이 인터페이스만 맞추면 된다.
     * 예외는 "검사하지 못함"이며 절대 통과로 취급하지 않는다.
     */
    public interface Scanner {
        ScanResult scan(String name, byte[] data) throws Exception;
    }

    public record Policy(String exportId, List<String> recipients, long expiresAt) {}

    /** NASCA 어댑터. */
    public interface Drm {
        /** NASCA 로 암호화된 파일이면 복호화하고, 아니면 그대로 돌려준다. */
        byte[] decrypt(byte[] data) throws Exception;

        /** 수신자·기간 정책을 적용한 반출본을 만든다. */
        byte[] protect(byte[] data, Policy p) throws Exception;
    }

    /**
     * 보안모듈을 HTTP 로 호출한다. 응답은 {"result":"pass|fail","errormsg":"","model":""}.
     * 그 밖의 모든 응답(다른 상태 코드, 다른 값, 형식 오류)은 "검사하지 못함"이다.
     */
    public record HttpScanner(String url) implements Scanner {
        public ScanResult scan(String name, byte[] data) throws Exception {
            Http.Resp r = Http.send("POST", url, Map.of("Content-Type", "application/octet-stream",
                    "X-File-Name", URLEncoder.encode(name, StandardCharsets.UTF_8)), data);
            if (r.status() != 200) throw new Exception("보안모듈 응답 코드 " + r.status());
            JsonNode n = Seal.JSON.readTree(r.body());
            return switch (n.path("result").asText()) {
                case "pass" -> new ScanResult(true, "", n.path("model").asText());
                case "fail" -> new ScanResult(false, n.path("errormsg").asText(), n.path("model").asText());
                default -> throw new Exception("보안모듈 응답 형식 오류");
            };
        }
    }

    /** 개발·시험용. 금칙어가 있으면 반려하고, errorOn 이 있으면 오류를 낸다. */
    public record MockScanner(List<String> deny, String errorOn) implements Scanner {
        public ScanResult scan(String name, byte[] data) throws Exception {
            String text = new String(data, StandardCharsets.UTF_8);
            if (errorOn != null && !errorOn.isEmpty() && text.contains(errorOn)) throw new Exception("보안모듈 응답 없음");
            for (String d : deny) if (text.contains(d)) return new ScanResult(false, "금칙어 포함: " + d, "mock-1");
            return new ScanResult(true, "", "mock-1");
        }
    }

    /** 개발·시험용. 실제 보호 기능이 없으며 흐름 확인에만 쓴다. */
    public static final class MockNasca implements Drm {
        static final byte[] MAGIC = "NASCA-MOCK\n".getBytes(StandardCharsets.UTF_8);

        public byte[] decrypt(byte[] data) throws Exception {
            if (data.length < MAGIC.length || !Arrays.equals(Arrays.copyOf(data, MAGIC.length), MAGIC)) return data;
            for (int i = MAGIC.length; i < data.length; i++)
                if (data[i] == '\n') return Arrays.copyOfRange(data, i + 1, data.length);
            throw new Exception("NASCA 형식 오류");
        }

        public byte[] protect(byte[] data, Policy p) throws Exception {
            var out = new java.io.ByteArrayOutputStream();
            out.write(MAGIC);
            out.write(Seal.JSON.writeValueAsBytes(p));
            out.write('\n');
            out.write(data);
            return out.toByteArray();
        }
    }

    @Configuration
    @ConditionalOnExpression("'${pft.role:}' == 'scan' or '${pft.role:}' == 'drm'")
    static class Wiring {
        @Bean
        Scanner scanner(Props p) {
            if (p.scannerUrl() != null && !p.scannerUrl().isBlank()) return new HttpScanner(p.scannerUrl());
            if (!p.allowMock()) {
                if ("scan".equals(p.role())) throw new IllegalStateException("pft.scanner-url 이 필요합니다");
                return (n, d) -> { throw new Exception("보안모듈 미설정"); };
            }
            if ("scan".equals(p.role())) log.warn("모의 보안검사로 실행 중. 운영에서 쓰면 안 됩니다");
            return new MockScanner(List.of("국가핵심기술", "TOP-SECRET"), "SCAN-ERROR");
        }

        @Bean
        Drm drm(Props p) {
            if (!p.allowMock())
                throw new IllegalStateException("NASCA 연동 어댑터가 아직 없습니다. 개발 환경에서만 pft.allow-mock=true 로 실행하세요");
            log.warn("모의 NASCA 로 실행 중. 반출본에 실제 보호가 걸리지 않습니다");
            return new MockNasca();
        }
    }
}
