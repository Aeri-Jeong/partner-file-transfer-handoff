package pft.common;

import com.fasterxml.jackson.databind.JsonNode;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

/** 방과 방 사이의 호출. */
public final class Http {
    private Http() {}

    private static final HttpClient CLIENT = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(5)).build();

    public record Resp(int status, java.net.http.HttpHeaders headers, byte[] body) {
        public String header(String name) { return headers.firstValue(name).orElse(""); }

        /** 2xx 가 아니면 상대가 보낸 사유를 담아 거부한다. */
        public Resp check() {
            if (status < 300) return this;
            String msg = new String(body, java.nio.charset.StandardCharsets.UTF_8);
            try {
                JsonNode n = Seal.JSON.readTree(body);
                if (n.hasNonNull("error")) msg = n.get("error").asText();
            } catch (Exception ignored) {
            }
            throw new Deny(status, msg);
        }

        public JsonNode json() {
            try {
                return Seal.JSON.readTree(body);
            } catch (Exception e) {
                throw new Deny(502, "응답 형식 오류");
            }
        }
    }

    public static Resp send(String method, String url, Map<String, String> headers, byte[] body) {
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(120))
                    .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
            if (headers != null) headers.forEach((k, v) -> { if (v != null && !v.isEmpty()) b.header(k, v); });
            HttpResponse<byte[]> r = CLIENT.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
            return new Resp(r.statusCode(), r.headers(), r.body());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new Deny(502, "연결 중단");
        } catch (Exception e) {
            throw new Deny(502, "연결할 수 없음: " + URI.create(url).getPath());
        }
    }

    public static JsonNode postJson(String url, Object in) {
        try {
            return send("POST", url, Map.of("Content-Type", "application/json"), Seal.JSON.writeValueAsBytes(in)).check().json();
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}
