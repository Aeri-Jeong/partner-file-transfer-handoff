package pft.audit;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.*;
import pft.Props;
import pft.common.Audit.Event;
import pft.common.Deny;
import pft.common.Seal;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CCTV. 추가만 가능한 이력 저장소.
 *
 * 각 기록은 직전 기록의 해시를 품는다(해시 체인). 중간의 한 줄이라도 고치거나 지우면
 * 그 뒤의 모든 해시가 맞지 않게 된다. 수정·삭제 API 는 존재하지 않는다.
 */
@RestController
@ConditionalOnProperty(name = "pft.role", havingValue = "audit")
public class AuditController {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(AuditController.class);

    private final Path file;
    private final Path worm; // 클러스터 밖 변경 불가 저장소로 나가는 사본
    private final List<Event> events;
    private String last = "";

    public AuditController(Props p) throws IOException {
        Path dir = Path.of(Props.must("data-dir", p.dataDir()));
        Files.createDirectories(dir);
        file = dir.resolve("audit.jsonl");
        if (p.wormDir() != null && !p.wormDir().isBlank()) {
            Files.createDirectories(Path.of(p.wormDir()));
            worm = Path.of(p.wormDir()).resolve("audit.jsonl");
        } else {
            worm = null;
        }
        // 기존 체인이 깨져 있으면 시작하지 않는다.
        events = readChain();
        if (!events.isEmpty()) last = events.get(events.size() - 1).hash();
    }

    static String hashOf(Event e) throws IOException {
        return Seal.sha256(Seal.JSON.writeValueAsBytes(e.with(e.seq(), e.ts(), e.prev(), "")));
    }

    private List<Event> readChain() throws IOException {
        List<Event> out = new ArrayList<>();
        if (!Files.exists(file)) return out;
        String prev = "";
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (line.isBlank()) continue;
            Event e;
            try {
                e = Seal.JSON.readValue(line, Event.class);
            } catch (IOException ex) {
                throw new IOException("이력 " + (out.size() + 1) + "번째 줄 형식 오류");
            }
            if (e.seq() != out.size() + 1 || !prev.equals(e.prev()) || !hashOf(e).equals(e.hash()))
                throw new IOException("이력 " + (out.size() + 1) + "번에서 해시 체인이 끊어짐(위변조 의심)");
            prev = e.hash();
            out.add(e);
        }
        return out;
    }

    @PostMapping("/events")
    @ResponseStatus(org.springframework.http.HttpStatus.CREATED)
    public synchronized Map<String, Object> append(@RequestBody Event in) throws IOException {
        if (in.action() == null || in.action().isBlank() || in.src() == null || in.src().isBlank())
            throw new Deny(400, "행위와 출처는 필수");
        Event e = in.with(events.size() + 1, Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(), last, "");
        e = e.with(e.seq(), e.ts(), e.prev(), hashOf(e));
        byte[] line = (Seal.JSON.writeValueAsString(e) + "\n").getBytes(StandardCharsets.UTF_8);
        Files.write(file, line, StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.SYNC);
        if (worm != null) Files.write(worm, line, StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.SYNC);
        events.add(e);
        last = e.hash();
        // 표준 출력에도 최신 해시를 남겨, 클러스터 로그 수집기가 별도 경로로 가져가게 한다.
        log.info("audit seq={} hash={} action={} actor={} result={}", e.seq(), e.hash(), e.action(), e.actor(), e.result());
        return Map.of("seq", e.seq(), "hash", e.hash());
    }

    @GetMapping("/events")
    public synchronized List<Event> query(@RequestParam(defaultValue = "") String actor, @RequestParam(defaultValue = "") String action,
                                          @RequestParam(defaultValue = "") String target, @RequestParam(defaultValue = "") String result,
                                          @RequestParam(defaultValue = "200") int limit) {
        if (limit <= 0 || limit > 1000) limit = 200;
        List<Event> out = new ArrayList<>();
        for (int i = events.size() - 1; i >= 0 && out.size() < limit; i--) {
            Event e = events.get(i);
            if ((actor.isEmpty() || actor.equals(e.actor())) && (action.isEmpty() || action.equals(e.action()))
                    && (target.isEmpty() || target.equals(e.target())) && (result.isEmpty() || result.equals(e.result()))) out.add(e);
        }
        return out;
    }

    /** 디스크의 이력을 처음부터 다시 읽어 체인을 검증한다. */
    @GetMapping("/verify")
    public synchronized Map<String, Object> verify() {
        Map<String, Object> out = new LinkedHashMap<>();
        try {
            List<Event> disk = readChain();
            if (disk.size() != events.size()) {
                out.put("ok", false);
                out.put("error", "기록 건수가 달라짐(삭제 의심)");
            } else {
                out.put("ok", true);
                out.put("count", disk.size());
                out.put("last_hash", last);
            }
        } catch (IOException e) {
            out.put("ok", false);
            out.put("error", e.getMessage());
        }
        return out;
    }
}
