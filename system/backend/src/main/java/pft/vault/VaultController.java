package pft.vault;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import pft.Props;
import pft.common.*;
import pft.common.Seal.Grant;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * 금고. 파일을 암호화해 네 칸에 나눠 보관한다.
 *
 *   pending    검사 대기. 검사실만 읽을 수 있다.
 *   clean      정상. 검사 통과 도장이 있어야만 들어온다.
 *   quarantine 격리. 보안감사만 읽을 수 있다.
 *   outbox     잠금(DRM) 처리된 반출본. 도장 세 개가 있어야만 나간다.
 *
 * 금고는 사무실을 믿지 않는다. 칸을 옮길 때는 검사실의 도장을, 반출본을 내줄 때는 도장 세 개를
 * 직접 검증하고, 열쇠는 매번 열쇠 보관소에 요청한다.
 */
@RestController
@ConditionalOnProperty(name = "pft.role", havingValue = "vault")
public class VaultController {
    private static final long MAX = 64L << 20;
    private static final List<String> AREAS = List.of("pending", "clean", "quarantine", "outbox");
    private static final Map<String, List<String>> READABLE = Map.of(
            "scan", List.of("pending", "clean"), "read", List.of("clean"), "download", List.of("clean"),
            "drm", List.of("clean"), "quarantine_read", List.of("quarantine"));

    record Meta(String id, String tenant, String sha256, int size, String wrapped) {
        String aad() { return tenant + "|" + id + "|" + sha256; }
    }

    private final Path dir;
    private final String kmsUrl;
    private final Seal.Keyring keys;
    private final Audit audit;

    public VaultController(Props p) throws IOException {
        dir = Path.of(Props.must("data-dir", p.dataDir()));
        for (String a : AREAS) Files.createDirectories(dir.resolve(a));
        kmsUrl = Props.must("kms-url", p.kmsUrl());
        keys = p.keyring();
        audit = p.audit();
    }

    private static void validId(String id) {
        if (id == null || !id.matches("[a-z0-9]{4,64}")) throw new Deny(400, "식별자 형식 오류");
    }

    private Optional<Meta> find(String id, String area) {
        try {
            Path f = dir.resolve(area).resolve(id + ".json");
            return Files.exists(f) ? Optional.of(Seal.JSON.readValue(Files.readAllBytes(f), Meta.class)) : Optional.empty();
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    private static byte[] body(HttpServletRequest r) throws IOException {
        byte[] data = r.getInputStream().readNBytes((int) MAX + 1);
        if (data.length > MAX) throw new Deny(413, "파일이 너무 큼");
        return data;
    }

    /** 열쇠 보관소에서 새 열쇠를 받아 암호화해 저장한다. */
    private Meta write(String area, String id, String grantToken, Grant g, byte[] data) throws IOException {
        JsonNode k = Http.postJson(kmsUrl + "/datakey", Map.of("grant", grantToken, "id", id));
        Meta m = new Meta(id, g.tenant(), Seal.sha256(data), data.length, k.get("wrapped").asText());
        Files.write(dir.resolve(area).resolve(id + ".bin"), Crypto.seal(Base64.getDecoder().decode(k.get("dek").asText()), data, m.aad()));
        Files.write(dir.resolve(area).resolve(id + ".json"), Seal.JSON.writeValueAsBytes(m));
        return m;
    }

    private byte[] decrypt(String area, Meta m, String dek) {
        try {
            return Crypto.open(Base64.getDecoder().decode(dek), Files.readAllBytes(dir.resolve(area).resolve(m.id() + ".bin")), m.aad());
        } catch (Exception e) {
            throw new Deny(500, "복호화 실패(저장된 파일이 변조됨)");
        }
    }

    private void relocate(String id, String from, String to) throws IOException {
        Files.move(dir.resolve(from).resolve(id + ".bin"), dir.resolve(to).resolve(id + ".bin"));
        Files.move(dir.resolve(from).resolve(id + ".json"), dir.resolve(to).resolve(id + ".json"));
    }

    private static ResponseEntity<byte[]> bytes(byte[] data) {
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM).header("Cache-Control", "no-store").body(data);
    }

    @PutMapping("/blobs/pending/{id}")
    public synchronized ResponseEntity<Void> putPending(@PathVariable String id, @RequestHeader("X-Grant") String token,
                                                        HttpServletRequest r) throws IOException {
        validId(id);
        var gs = keys.verifyGrant(token);
        if (!"store".equals(gs.grant().action()) || !id.equals(gs.grant().versionId())) throw new Deny(403, "저장 허가서가 올바르지 않음");
        byte[] data = body(r);
        if (!Seal.sha256(data).equals(gs.grant().sha256())) throw new Deny(400, "허가서의 내용 해시와 실제 파일이 다름");
        for (String a : AREAS) if (find(id, a).isPresent()) throw new Deny(409, "이미 존재하는 버전(덮어쓰기 불가)");
        write("pending", id, token, gs.grant(), data);
        audit.tryLog(gs.session(), "금고 입고", id, "성공", "검사 대기");
        return ResponseEntity.status(201).build();
    }

    /** 파일 내용을 평문으로 내준다. 받는 쪽은 검사실뿐이어야 하며(네트워크 정책), 허가서의 행위와 칸이 맞아야 한다. */
    @GetMapping("/blobs/{area}/{id}")
    public ResponseEntity<byte[]> get(@PathVariable String area, @PathVariable String id, @RequestHeader("X-Grant") String token) {
        validId(id);
        var gs = keys.verifyGrant(token);
        Grant g = gs.grant();
        if (!id.equals(g.versionId()) || !READABLE.getOrDefault(g.action(), List.of()).contains(area)) {
            audit.tryLog(gs.session(), "금고 출고", id, "차단", "허가서와 요청이 맞지 않음: " + g.action() + "/" + area);
            throw new Deny(403, "허가서와 요청이 맞지 않음");
        }
        if ("quarantine_read".equals(g.action()) && !gs.session().has("auditor")) throw new Deny(403, "격리 파일은 보안감사만 열 수 있음");
        Meta m = find(id, area).orElseThrow(() -> new Deny(404, "해당 칸에 파일이 없음"));
        if (!m.tenant().equals(g.tenant())) throw new Deny(403, "허가서의 협력사 구분이 파일과 다름");
        JsonNode k;
        try {
            k = Http.postJson(kmsUrl + "/unwrap", Map.of("grant", token, "id", id, "wrapped", m.wrapped()));
        } catch (Deny d) {
            throw new Deny(d.status < 500 ? d.status : 502, "열쇠 보관소가 거부: " + d.getMessage());
        }
        byte[] data = decrypt(area, m, k.get("dek").asText());
        // 기록을 남기지 못하면 내주지 않는다.
        audit.log(gs.session(), "금고 출고", id, "성공", g.action() + "/" + area);
        return bytes(data);
    }

    /** 검사 대기 칸의 파일을 검사실 도장에 따라 정상 또는 격리 칸으로 옮긴다. 통과 도장 없이 정상 칸에 들어가는 길은 없다. */
    @PostMapping("/move")
    public synchronized Map<String, String> move(@RequestBody JsonNode q) throws IOException {
        Seal.ScanStamp st;
        try {
            st = Seal.verify(keys.scan(), Seal.Kind.scan, q.path("stamp").asText(), Seal.ScanStamp.class);
        } catch (Seal.SealException e) {
            throw new Deny(403, "검사 도장이 올바르지 않음");
        }
        String id = q.path("version_id").asText();
        validId(id);
        Meta m = find(id, "pending").orElseThrow(() -> new Deny(404, "검사 대기 칸에 파일이 없음"));
        if (!m.id().equals(st.versionId()) || !m.sha256().equals(st.sha256()) || !"upload".equals(st.purpose()))
            throw new Deny(403, "도장이 이 파일의 것이 아님");
        String to = "pass".equals(st.result()) ? "clean" : "quarantine";
        relocate(id, "pending", to);
        audit.tryLog(Audit.SYSTEM, "금고 칸 이동", id, "성공", "pending→" + to);
        return Map.of("area", to);
    }

    /** 파일을 격리 칸으로 옮긴다(사용자 삭제). 격리 방향으로만 움직인다. */
    @PostMapping("/discard")
    public synchronized ResponseEntity<Void> discard(@RequestHeader("X-Grant") String token) throws IOException {
        var gs = keys.verifyGrant(token);
        Grant g = gs.grant();
        if (!"delete".equals(g.action())) throw new Deny(403, "삭제 허가서가 올바르지 않음");
        validId(g.versionId());
        for (String from : List.of("clean", "pending")) {
            Optional<Meta> m = find(g.versionId(), from);
            if (m.isEmpty()) continue;
            if (!m.get().tenant().equals(g.tenant())) throw new Deny(403, "허가서의 협력사 구분이 파일과 다름");
            relocate(g.versionId(), from, "quarantine");
            audit.tryLog(gs.session(), "금고 칸 이동", g.versionId(), "성공", from + "→quarantine");
            return ResponseEntity.noContent().build();
        }
        throw new Deny(404, "파일이 없음");
    }

    @PutMapping("/outbox/{id}")
    public synchronized ResponseEntity<Map<String, String>> putOutbox(@PathVariable String id, @RequestHeader("X-Grant") String token,
                                                                      HttpServletRequest r) throws IOException {
        validId(id);
        var gs = keys.verifyGrant(token);
        if (!"drm".equals(gs.grant().action()) || !id.equals(gs.grant().exportId())) throw new Deny(403, "잠금 처리 허가서가 올바르지 않음");
        if (find(id, "outbox").isPresent()) throw new Deny(409, "이미 만들어진 반출본");
        Meta m = write("outbox", id, token, gs.grant(), body(r));
        audit.tryLog(gs.session(), "반출본 입고", id, "성공", "");
        return ResponseEntity.status(201).body(Map.of("sha256", m.sha256()));
    }

    /** 반출본을 내준다. 세 번째 자물쇠: 도장 세 개를 금고가 직접 확인한다. */
    @GetMapping("/outbox/{id}")
    public ResponseEntity<byte[]> getOutbox(@PathVariable String id, @RequestHeader(value = "X-Session", defaultValue = "") String session,
                                            @RequestHeader(value = "X-Scan-Stamp", defaultValue = "") String scan,
                                            @RequestHeader(value = "X-Approval-Stamp", defaultValue = "") String approval,
                                            @RequestHeader(value = "X-DRM-Stamp", defaultValue = "") String drm) {
        validId(id);
        Seal.Bundle b = new Seal.Bundle(scan, approval, drm);
        Seal.Verified v;
        try {
            v = keys.verifyBundle(session, b);
            if (!id.equals(v.approval().exportId())) throw new Seal.SealException("반출 건 번호가 다름");
        } catch (Seal.SealException e) {
            audit.tryLog(Seal.Session.anonymous(""), "반출본 출고", id, "차단", e.getMessage());
            throw new Deny(403, "반출 도장 검증 실패: " + e.getMessage());
        }
        Meta m = find(id, "outbox").orElseThrow(() -> new Deny(404, "반출본이 없음"));
        if (!m.sha256().equals(v.drm().outSha256()) || !m.tenant().equals(v.approval().tenant()))
            throw new Deny(403, "잠금 도장이 이 반출본의 것이 아님");
        JsonNode k;
        try {
            k = Http.postJson(kmsUrl + "/unwrap-export", Map.of("session", session, "bundle", b, "wrapped", m.wrapped()));
        } catch (Deny d) {
            throw new Deny(d.status < 500 ? d.status : 502, "열쇠 보관소가 거부: " + d.getMessage());
        }
        byte[] data = decrypt("outbox", m, k.get("dek").asText());
        audit.log(v.session(), "반출본 출고", id, "성공", "");
        return bytes(data);
    }
}
