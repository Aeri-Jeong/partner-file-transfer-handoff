package com.safews.file.auth;

import com.safews.file.web.ApiException;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;

/**
 * 요청을 보낸 사용자.
 *
 * 주의: 참고 코드는 X-User-Id 헤더를 그대로 믿는다. 누구나 남의 ID 를 넣을 수 있으므로 개발 확인용으로만 쓴다.
 * 실제 개발에서는 safews 의 SSO/JWT 검증 결과에서 사용자를 꺼내도록 from() 을 교체한다.
 */
public record CurrentUser(String userId, UserType type, String ip) {

    public enum UserType { EMPLOYEE, PARTNER }

    public static CurrentUser from(HttpServletRequest request) {
        String id = request.getHeader("X-User-Id");
        if (id == null || id.isBlank()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "로그인이 필요합니다.");
        }
        String type = request.getHeader("X-User-Type");
        UserType userType = "PARTNER".equalsIgnoreCase(type) ? UserType.PARTNER : UserType.EMPLOYEE;
        // Ingress 뒤에서는 실제 접속 IP 가 X-Forwarded-For 에 들어온다. 신뢰할 프록시 설정과 함께 처리할 것.
        return new CurrentUser(id.trim(), userType, request.getRemoteAddr());
    }
}
