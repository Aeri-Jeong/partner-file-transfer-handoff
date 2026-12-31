package pft.common;

import java.util.Map;

/** CCTV 에 이력을 남기는 클라이언트. */
public final class Audit {
    private final String url;
    private final String src;

    public Audit(String url, String src) {
        this.url = url;
        this.src = src;
    }

    public record Event(long seq, String ts, String src, String actor, String utype, String ip, String zone, String action,
                        String target, String result, String detail, String prev, String hash) {
        public Event with(long seq, String ts, String prev, String hash) {
            return new Event(seq, ts, src, actor, utype, ip, zone, action, target, result, detail, prev, hash);
        }
    }

    /**
     * 이력을 남긴다. 실패하면 예외가 나며, 파일 내용을 내보내는 경로는 그대로 중단된다
     * (기록 없이는 반출 없음).
     */
    public void log(Seal.Session s, String action, String target, String result, String detail) {
        if (url == null || url.isBlank()) throw new Deny(503, "이력 저장소 미설정");
        var e = new Event(0, "", src, s.sub(), s.utype(), s.ip(), s.zone(), action, nz(target), result, nz(detail), "", "");
        try {
            Http.send("POST", url + "/events", Map.of("Content-Type", "application/json"), Seal.JSON.writeValueAsBytes(e)).check();
        } catch (Deny d) {
            throw new Deny(503, "이력을 남길 수 없어 중단");
        } catch (Exception ex) {
            throw new Deny(503, "이력을 남길 수 없어 중단");
        }
    }

    /** 거부·실패처럼 어차피 내보내지 않는 경우의 기록. 기록 실패가 응답을 바꾸지 않는다. */
    public void tryLog(Seal.Session s, String action, String target, String result, String detail) {
        try {
            log(s, action, target, result, detail);
        } catch (RuntimeException ignored) {
        }
    }

    public static final Seal.Session SYSTEM = new Seal.Session("system", "", "", "", java.util.List.of(), "", "", 0, 0, "");

    private static String nz(String s) { return s == null ? "" : s; }
}
