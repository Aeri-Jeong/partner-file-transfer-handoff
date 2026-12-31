package pft.common;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

/** 모든 방이 공통으로 쓰는 웹 설정: 거부 응답 형식, 상태 확인, 접속 IP. */
public final class Web {
    private Web() {}

    @RestControllerAdvice
    public static class Errors {
        @ExceptionHandler(Deny.class)
        ResponseEntity<Map<String, String>> deny(Deny e) {
            return ResponseEntity.status(e.status).contentType(MediaType.APPLICATION_JSON).header("Cache-Control", "no-store")
                    .body(Map.of("error", e.getMessage()));
        }

        @ExceptionHandler(Seal.SealException.class)
        ResponseEntity<Map<String, String>> seal(Seal.SealException e) {
            return ResponseEntity.status(401).contentType(MediaType.APPLICATION_JSON).body(Map.of("error", e.getMessage()));
        }
    }

    @RestController
    public static class Health {
        @GetMapping("/healthz")
        String ok() { return "ok"; }
    }

    /** trustProxy 는 앞단 인그레스가 X-Forwarded-For 를 덧붙이도록 설정된 경우에만 켠다. */
    public static String clientIp(HttpServletRequest r, boolean trustProxy) {
        if (trustProxy) {
            String xff = r.getHeader("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) {
                String[] parts = xff.split(",");
                return parts[parts.length - 1].trim();
            }
        }
        return r.getRemoteAddr();
    }
}
