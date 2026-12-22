package com.safews.file.onlyoffice;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * ONLYOFFICE 와 주고받는 JWT(HS256) 서명·검증. 외부 라이브러리 없이 JDK 만 사용한다.
 * 사내에 승인된 JWT 라이브러리가 있으면 그것으로 바꿔도 된다.
 */
public final class JwtHs256 {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();
    private static final String HEADER = B64.encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));

    private JwtHs256() {}

    public static String sign(Map<String, Object> payload, String secret) {
        try {
            String body = B64.encodeToString(MAPPER.writeValueAsBytes(payload));
            String signingInput = HEADER + "." + body;
            return signingInput + "." + B64.encodeToString(hmac(signingInput, secret));
        } catch (Exception e) {
            throw new IllegalStateException("JWT 서명 실패", e);
        }
    }

    /** 서명이 맞으면 payload 를 돌려주고, 아니면 예외를 던진다. */
    public static Map<String, Object> verify(String token, String secret) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length != 3) {
                throw new IllegalArgumentException("JWT 형식이 아닙니다.");
            }
            Map<String, Object> header = MAPPER.readValue(B64D.decode(parts[0]), new TypeReference<>() {});
            if (!"HS256".equals(header.get("alg"))) {
                throw new IllegalArgumentException("허용하지 않는 서명 방식입니다.");
            }
            byte[] expected = hmac(parts[0] + "." + parts[1], secret);
            if (!MessageDigest.isEqual(expected, B64D.decode(parts[2]))) {
                throw new IllegalArgumentException("JWT 서명이 맞지 않습니다.");
            }
            Map<String, Object> payload = MAPPER.readValue(B64D.decode(parts[1]), new TypeReference<>() {});
            Object exp = payload.get("exp");
            if (exp instanceof Number n && n.longValue() < System.currentTimeMillis() / 1000) {
                throw new IllegalArgumentException("JWT 가 만료되었습니다.");
            }
            return payload;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("JWT 를 읽지 못했습니다.", e);
        }
    }

    static byte[] hmac(String data, String secret) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }
}
