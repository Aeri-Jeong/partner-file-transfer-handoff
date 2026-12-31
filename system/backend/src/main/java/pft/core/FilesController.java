package pft.core;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import pft.common.Deny;
import pft.common.Directory;
import pft.common.Http;
import pft.common.Seal;
import pft.common.Seal.Kind;
import pft.common.Seal.ScanStamp;
import pft.core.Core.Actor;
import pft.core.Core.FileRow;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

import static pft.core.Core.num;
import static pft.core.Core.str;

/** 파일, 공유, 격리, 이력 조회. */
@RestController
@ConditionalOnProperty(name = "pft.role", havingValue = "core")
public class FilesController {
    private final Core c;

    public FilesController(Core c) { this.c = c; }

    @GetMapping("/api/me")
    public Map<String, Object> me(HttpServletRequest r) {
        var s = c.actor(r).s();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.sub());
        m.put("name", s.name());
        m.put("type", s.utype());
        m.put("partner", s.tenant());
        m.put("roles", s.roles());
        m.put("zone", s.zone());
        return m;
    }

    /** 공유·반출 대상을 고르기 위한 명부. 임직원만 본다. */
    @GetMapping("/api/users")
    public List<Map<String, Object>> users(HttpServletRequest r) {
        Actor a = c.actor(r);
        if (!a.employee()) throw c.deny(a, "명부 조회", "", "명부는 사내망의 임직원만 볼 수 있음");
        List<Map<String, Object>> out = new ArrayList<>();
        for (Directory.User u : c.dir.users()) {
            if (c.dir.usable(u.id()).isEmpty()) continue;
            out.add(Map.of("id", u.id(), "name", u.name(), "type", u.type(), "partner", u.partner()));
        }
        return out;
    }

    @GetMapping("/api/partners")
    public List<Map<String, Object>> partners(HttpServletRequest r) {
        Actor a = c.actor(r);
        if (!a.employee()) throw c.deny(a, "명부 조회", "", "명부는 사내망의 임직원만 볼 수 있음");
        return c.dir.partners().stream().map(p -> Map.<String, Object>of("id", p.id(), "name", p.name())).toList();
    }

    // ---- 공간 ----

    @PostMapping("/api/spaces")
    public ResponseEntity<Map<String, String>> createSpace(@RequestBody JsonNode q, HttpServletRequest r) {
        Actor a = c.actor(r);
        if (!a.employee()) throw c.deny(a, "공간 생성", "", "공간은 사내망의 임직원만 만들 수 있음");
        String name = q.path("name").asText("").trim(), partner = q.path("partner_id").asText("");
        if (name.isEmpty() || c.dir.partner(partner).isEmpty()) throw new Deny(400, "공간 이름과 등록된 대상 협력사가 필요합니다");
        String id = Seal.newId("sp");
        c.db.update("INSERT INTO spaces VALUES(?,?,?,?,?)", id, name, a.s().sub(), partner, Seal.now());
        c.audit.tryLog(a.s(), "공간 생성", id, "성공", name + " / " + partner);
        return ResponseEntity.status(201).body(Map.of("id", id));
    }

    @GetMapping("/api/spaces")
    public List<Map<String, Object>> spaces(HttpServletRequest r) {
        Actor a = c.actor(r);
        var rows = "partner".equals(a.s().utype())
                ? c.db.queryForList("SELECT * FROM spaces WHERE partner_id=?", a.s().tenant())
                : c.db.queryForList("SELECT * FROM spaces WHERE owner=?", a.s().sub());
        return rows.stream().map(x -> Map.<String, Object>of("id", str(x, "id"), "name", str(x, "name"), "owner", str(x, "owner"),
                "partner_id", str(x, "partner_id"))).toList();
    }

    // ---- 업로드와 검사 ----

    record ShareReq(String userId, List<String> perms, String expiresAt) {}

    /** 공유 요청이 정책에 맞는지 보고 만료 시각을 돌려준다. */
    private long checkShare(FileRow f, ShareReq q) {
        Directory.User u = c.dir.usable(q.userId() == null ? "" : q.userId()).orElseThrow(() -> new Deny(400, "공유 대상이 유효한 사용자가 아님"));
        if (u.id().equals(f.owner())) throw new Deny(400, "소유자에게는 공유할 필요가 없음");
        if (q.perms() == null || q.perms().isEmpty()) throw new Deny(400, "권한을 하나 이상 지정해야 함");
        for (String p : q.perms()) {
            if (!Core.PERMS.contains(p)) throw new Deny(400, "알 수 없는 권한 " + p);
            if (u.type().equals("partner") && (p.equals("share") || p.equals("export")))
                throw new Deny(400, "협력사에는 열람·편집·다운로드 권한만 줄 수 있음");
        }
        // 협력사 사이의 벽: A사 공간의 파일은 A사 사람에게만 공유할 수 있다.
        if (u.type().equals("partner") && !u.partner().equals(f.tenant())) throw new Deny(400, "이 공간의 대상 협력사 소속이 아닌 사용자");
        long exp;
        try {
            exp = Instant.parse(q.expiresAt()).getEpochSecond();
        } catch (Exception e) {
            exp = 0;
        }
        if (exp <= Seal.now()) throw new Deny(400, "만료일은 필수이며 미래여야 함");
        return exp;
    }

    private static byte[] read(MultipartFile file) throws IOException {
        if (file == null || file.isEmpty() || file.getSize() > Core.MAX_UPLOAD) throw new Deny(413, "빈 파일이거나 허용 크기를 넘음");
        return file.getBytes();
    }

    /** 새 버전을 금고의 검사 대기 칸에 넣는다. */
    private String store(Actor a, FileRow f, String versionId, byte[] data) {
        String sha = Seal.sha256(data);
        try {
            Http.send("PUT", c.vaultUrl + "/blobs/pending/" + versionId, Map.of("X-Grant", c.grant(a, "store", f, versionId, sha, "")), data).check();
        } catch (Deny d) {
            throw new Deny(502, "금고에 저장하지 못함");
        }
        return sha;
    }

    @PostMapping("/api/files")
    public ResponseEntity<Map<String, String>> upload(@RequestParam("space_id") String spaceId, @RequestParam(value = "shares", required = false) String shares,
                                                      @RequestParam("file") MultipartFile file, HttpServletRequest r) throws IOException {
        Actor a = c.actor(r);
        if (!a.employee()) throw c.deny(a, "업로드", "", "새 파일은 사내망의 임직원만 올릴 수 있음");
        var sp = c.db.queryForList("SELECT * FROM spaces WHERE id=?", spaceId).stream().findFirst().orElse(null);
        if (sp == null || !str(sp, "owner").equals(a.s().sub())) throw c.deny(a, "업로드", spaceId, "본인 소유의 공간에만 올릴 수 있음");
        byte[] data = read(file);
        String name = file.getOriginalFilename() == null ? "파일" : file.getOriginalFilename();
        FileRow f = new FileRow(Seal.newId("f"), spaceId, name, a.s().sub(), "SCANNING", "", str(sp, "partner_id"));
        // 공유 대상은 업로드할 때 함께 지정하고, 검사 통과 후에야 활성화된다.
        List<ShareReq> reqs = new ArrayList<>();
        List<Long> exps = new ArrayList<>();
        if (shares != null && !shares.isBlank()) {
            try {
                for (JsonNode n : Seal.JSON.readTree(shares)) reqs.add(Seal.JSON.treeToValue(n, ShareReq.class));
            } catch (Exception e) {
                throw new Deny(400, "shares 형식 오류");
            }
        }
        for (ShareReq q : reqs) exps.add(checkShare(f, q));
        String vid = Seal.newId("v");
        String sha = store(a, f, vid, data);
        long now = Seal.now();
        c.db.update("INSERT INTO files(id, space_id, name, owner, status, created_at) VALUES(?,?,?,?,?,?)", f.id(), spaceId, name, f.owner(), "SCANNING", now);
        c.db.update("INSERT INTO versions VALUES(?,?,?,?,?,?,?,?,?)", vid, f.id(), 1, sha, data.length, a.s().sub(), "upload", "SCANNING", now);
        for (int i = 0; i < reqs.size(); i++)
            c.db.update("INSERT INTO shares(id, file_id, user_id, perms, expires_at, active, created_by, created_at) VALUES(?,?,?,?,?,0,?,?)",
                    Seal.newId("sh"), f.id(), reqs.get(i).userId(), String.join(",", reqs.get(i).perms()), exps.get(i), a.s().sub(), now);
        c.audit.tryLog(a.s(), "업로드", f.id(), "성공", name + " v1 sha256=" + sha);
        c.pool.submit(() -> scanUpload(a, f, vid, sha));
        return ResponseEntity.status(201).body(Map.of("id", f.id(), "version_id", vid, "status", "SCANNING"));
    }

    @PostMapping("/api/files/{id}/versions")
    public ResponseEntity<Map<String, String>> newVersion(@PathVariable String id, @RequestParam("file") MultipartFile file, HttpServletRequest r) throws IOException {
        Actor a = c.actor(r);
        FileRow f = c.file(id).filter(x -> c.can(a, x, "edit")).orElseThrow(() -> c.deny(a, "새 버전 저장", id, "편집 권한이 없음"));
        byte[] data = read(file);
        String vid = Seal.newId("v");
        String sha = store(a, f, vid, data);
        // 이전 버전은 지우지 않는다. 새 버전은 검사를 통과해야 현재 버전이 된다.
        c.db.update("INSERT INTO versions SELECT ?,?,COALESCE(MAX(ver_no),0)+1,?,?,?,?,?,? FROM versions WHERE file_id=?",
                vid, f.id(), sha, data.length, a.s().sub(), "upload", "SCANNING", Seal.now(), f.id());
        c.audit.tryLog(a.s(), "새 버전 저장", f.id(), "성공", "version=" + vid + " sha256=" + sha);
        c.pool.submit(() -> scanUpload(a, f, vid, sha));
        return ResponseEntity.status(201).body(Map.of("id", f.id(), "version_id", vid, "status", "SCANNING"));
    }

    record Scanned(ScanStamp stamp, String token) {}

    /** 검사실에 검사를 맡기고, 돌아온 도장을 검사실의 열쇠로 직접 확인한다. */
    Scanned callScan(Actor a, FileRow f, String vid, String sha, String area, String purpose, String exportId) {
        Map<String, String> q = Map.of("grant", c.grant(a, "scan", f, vid, sha, exportId), "area", area, "purpose", purpose,
                "export_id", exportId, "name", f.name());
        String token = Http.postJson(c.scanUrl + "/scan", q).path("stamp").asText();
        ScanStamp st = Seal.verify(c.keys.scan(), Kind.scan, token, ScanStamp.class);
        if (!vid.equals(st.versionId()) || !sha.equals(st.sha256()) || !purpose.equals(st.purpose())
                || !exportId.equals(st.exportId() == null ? "" : st.exportId())) throw new Deny(502, "검사 도장이 요청한 대상과 다름");
        c.db.update("INSERT INTO scans(version_id, purpose, export_id, result, reason, engine, scanned_at) VALUES(?,?,?,?,?,?,?)",
                vid, purpose, exportId, st.result(), st.reason(), st.engine(), st.at());
        return new Scanned(st, token);
    }

    /**
     * 업로드 검사를 돌리고 결과에 따라 상태를 바꾼다.
     * 통과 도장을 받아 금고가 정상 칸으로 옮긴 경우에만 '정상'이 된다. 그 밖의 모든 경우는 정상이 아니다.
     */
    void scanUpload(Actor a, FileRow f, String vid, String sha) {
        Scanned sc;
        try {
            sc = callScan(a, f, vid, sha, "pending", "upload", "");
            Http.postJson(c.vaultUrl + "/move", Map.of("version_id", vid, "stamp", sc.token()));
        } catch (RuntimeException e) {
            c.db.update("UPDATE versions SET status='HOLD' WHERE id=?", vid);
            c.db.update("UPDATE files SET status='HOLD' WHERE id=? AND current_version=''", f.id());
            c.audit.tryLog(a.s(), "보안검사", vid, "실패", "검사 보류: " + e.getMessage());
            return;
        }
        if ("pass".equals(sc.stamp().result())) {
            c.db.update("UPDATE versions SET status='ACTIVE' WHERE id=?", vid);
            c.db.update("UPDATE files SET status='ACTIVE', current_version=? WHERE id=? AND status<>'DELETED'", vid, f.id());
            c.db.update("UPDATE shares SET active=1 WHERE file_id=? AND revoked_at=0", f.id());
            c.audit.tryLog(a.s(), "보안검사", vid, "성공", "pass / " + sc.stamp().engine());
        } else {
            c.db.update("UPDATE versions SET status='REJECTED' WHERE id=?", vid);
            c.db.update("UPDATE files SET status='REJECTED' WHERE id=? AND current_version=''", f.id());
            c.audit.tryLog(a.s(), "보안검사", vid, "성공", "fail(반려·격리): " + sc.stamp().reason());
        }
    }

    @PostMapping("/api/files/{id}/rescan")
    public ResponseEntity<Map<String, String>> rescan(@PathVariable String id, HttpServletRequest r) {
        Actor a = c.actor(r);
        FileRow f = c.file(id).filter(x -> a.employee() && x.owner().equals(a.s().sub()))
                .orElseThrow(() -> c.deny(a, "재검사", id, "소유자만 재검사를 요청할 수 있음"));
        var v = c.db.queryForList("SELECT id, sha256 FROM versions WHERE file_id=? AND status='HOLD' ORDER BY ver_no DESC LIMIT 1", id)
                .stream().findFirst().orElseThrow(() -> new Deny(409, "검사 보류 중인 버전이 없습니다"));
        String vid = str(v, "id");
        c.db.update("UPDATE versions SET status='SCANNING' WHERE id=?", vid);
        c.db.update("UPDATE files SET status='SCANNING' WHERE id=? AND status='HOLD'", id);
        c.pool.submit(() -> scanUpload(a, f, vid, str(v, "sha256")));
        return ResponseEntity.status(202).body(Map.of("version_id", vid, "status", "SCANNING"));
    }

    // ---- 조회 ----

    @GetMapping("/api/files")
    public List<Map<String, Object>> list(HttpServletRequest r) {
        Actor a = c.actor(r);
        List<Map<String, Object>> out = new ArrayList<>();
        for (String id : c.db.queryForList("SELECT id FROM files WHERE owner=? UNION SELECT file_id FROM shares WHERE user_id=?",
                String.class, a.s().sub(), a.s().sub())) {
            // 소유자는 검사 중·반려 상태도 보지만, 그 밖의 사람에게는 정상 파일만 보인다.
            c.file(id).filter(f -> c.mine(a, f) || c.can(a, f, "view")).ifPresent(f -> {
                Map<String, Object> m = f.view();
                m.put("mine", c.mine(a, f));
                out.add(m);
            });
        }
        return out;
    }

    @GetMapping("/api/files/{id}")
    public Map<String, Object> get(@PathVariable String id, HttpServletRequest r) {
        Actor a = c.actor(r);
        // 없는 파일과 권한 없는 파일을 구분해 알려 주지 않는다.
        FileRow f = c.file(id).filter(x -> c.mine(a, x) || c.can(a, x, "view")).orElseThrow(() -> c.deny(a, "파일 조회", id, "파일이 없거나 권한이 없음"));
        boolean mine = c.mine(a, f);
        Map<String, Object> out = f.view();
        out.put("mine", mine);
        Map<String, Boolean> can = new LinkedHashMap<>();
        for (String p : Core.PERMS) can.put(p, c.can(a, f, p));
        out.put("can", can);
        List<Map<String, Object>> versions = new ArrayList<>();
        for (var v : c.db.queryForList("SELECT v.*, COALESCE((SELECT reason FROM scans s WHERE s.version_id=v.id AND s.purpose='upload' ORDER BY s.id DESC LIMIT 1),'') AS reject_reason FROM versions v WHERE v.file_id=? ORDER BY v.ver_no", id)) {
            if (!mine && !"ACTIVE".equals(str(v, "status"))) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", str(v, "id"));
            m.put("no", num(v, "ver_no"));
            m.put("sha256", str(v, "sha256"));
            m.put("size", num(v, "size_bytes"));
            m.put("created_by", str(v, "created_by"));
            m.put("status", str(v, "status"));
            m.put("created_at", num(v, "created_at"));
            m.put("reject_reason", str(v, "reject_reason"));
            versions.add(m);
        }
        out.put("versions", versions);
        if (mine) {
            List<Map<String, Object>> shares = new ArrayList<>();
            for (var s : c.db.queryForList("SELECT * FROM shares WHERE file_id=?", id)) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("id", str(s, "id"));
                m.put("user_id", str(s, "user_id"));
                m.put("perms", List.of(str(s, "perms").split(",")));
                m.put("expires_at", num(s, "expires_at"));
                m.put("active", num(s, "active") == 1 && num(s, "revoked_at") == 0);
                m.put("revoked", num(s, "revoked_at") != 0);
                shares.add(m);
            }
            out.put("shares", shares);
        }
        return out;
    }

    /** 검사실에 열람을 맡기고 결과를 사용자에게 전달한다. */
    private ResponseEntity<byte[]> render(String grant, String name, boolean attach) {
        Http.Resp resp;
        try {
            resp = Http.send("POST", c.viewUrl + "/render", Map.of("X-Grant", grant), null).check();
        } catch (Deny d) {
            throw new Deny(403, "파일을 열 수 없음: " + d.getMessage());
        }
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM)
                .header("Content-Disposition", (attach ? "attachment" : "inline") + "; filename*=UTF-8''" + URLEncoder.encode(name, StandardCharsets.UTF_8).replace("+", "%20"))
                .header("Cache-Control", "no-store").header("X-Content-Type-Options", "nosniff")
                .header("X-Watermark", resp.header("X-Watermark")).body(resp.body());
    }

    @GetMapping("/api/files/{id}/content")
    public ResponseEntity<byte[]> content(@PathVariable String id, @RequestParam(defaultValue = "view") String mode, HttpServletRequest r) {
        Actor a = c.actor(r);
        boolean download = "download".equals(mode);
        String perm = download ? "download" : "view", label = download ? "다운로드" : "웹 열람";
        FileRow f = c.file(id).filter(x -> c.can(a, x, perm)).orElseThrow(() -> c.deny(a, label, id, "파일이 없거나 권한이 없음"));
        var v = c.version(f.current()).orElseThrow(() -> new Deny(500, "현재 버전을 찾을 수 없음"));
        // 기록을 남기지 못하면 열어 주지 않는다.
        c.audit.log(a.s(), label, f.id(), "성공", "version=" + f.current());
        try {
            return render(c.grant(a, download ? "download" : "read", f, f.current(), str(v, "sha256"), ""), f.name(), download);
        } catch (Deny d) {
            c.audit.tryLog(a.s(), label, f.id(), "실패", d.getMessage());
            throw d;
        }
    }

    @DeleteMapping("/api/files/{id}")
    public ResponseEntity<Void> delete(@PathVariable String id, HttpServletRequest r) {
        Actor a = c.actor(r);
        FileRow f = c.file(id).filter(x -> c.mine(a, x)).orElseThrow(() -> c.deny(a, "삭제", id, "소유자만 삭제할 수 있음"));
        // 화면에서 사라지고 모든 공유가 회수된다. 원본과 전 버전은 격리 칸에 보관한다.
        c.db.update("UPDATE files SET status='DELETED' WHERE id=?", id);
        c.db.update("UPDATE shares SET revoked_at=? WHERE file_id=? AND revoked_at=0", Seal.now(), id);
        c.db.update("UPDATE exports SET status='REVOKED' WHERE file_id=? AND status NOT IN ('REJECTED','EXPIRED','REVOKED')", id);
        int moved = 0, failed = 0;
        for (var v : c.db.queryForList("SELECT id, sha256 FROM versions WHERE file_id=? AND status IN ('ACTIVE','HOLD','SCANNING')", id)) {
            try {
                Http.send("POST", c.vaultUrl + "/discard", Map.of("X-Grant", c.grant(a, "delete", f, str(v, "id"), str(v, "sha256"), "")), null).check();
                c.db.update("UPDATE versions SET status='QUARANTINED' WHERE id=?", str(v, "id"));
                moved++;
            } catch (Deny d) {
                failed++;
            }
        }
        c.audit.tryLog(a.s(), "삭제", id, "성공", "격리 보관 " + moved + "건, 이동 실패 " + failed + "건");
        return ResponseEntity.noContent().build();
    }

    // ---- 공유 ----

    @PostMapping("/api/files/{id}/shares")
    public ResponseEntity<Map<String, String>> addShare(@PathVariable String id, @RequestBody JsonNode body, HttpServletRequest r) {
        Actor a = c.actor(r);
        ShareReq q = Seal.JSON.convertValue(body, ShareReq.class);
        FileRow f = c.file(id).orElseThrow(() -> c.deny(a, "권한 부여", id, "공유 권한이 없음"));
        boolean owner = c.mine(a, f) && !"REJECTED".equals(f.status());
        if (!owner && !c.can(a, f, "share")) throw c.deny(a, "권한 부여", id, "공유 권한이 없음");
        long exp = checkShare(f, q);
        // 공유 권한자는 자기가 가진 것보다 넓은 권한을 줄 수 없다.
        if (!owner) for (String p : q.perms()) if (!c.can(a, f, p)) throw c.deny(a, "권한 부여", id, "본인에게 없는 권한은 줄 수 없음");
        String sid = Seal.newId("sh");
        c.db.update("INSERT INTO shares(id, file_id, user_id, perms, expires_at, active, created_by, created_at) VALUES(?,?,?,?,?,?,?,?)",
                sid, id, q.userId(), String.join(",", q.perms()), exp, "ACTIVE".equals(f.status()) ? 1 : 0, a.s().sub(), Seal.now());
        c.audit.tryLog(a.s(), "권한 부여", id, "성공", q.userId() + " ← " + String.join(",", q.perms()) + ", 만료 " + q.expiresAt());
        return ResponseEntity.status(201).body(Map.of("id", sid));
    }

    @DeleteMapping("/api/files/{id}/shares/{sid}")
    public ResponseEntity<Void> revokeShare(@PathVariable String id, @PathVariable String sid, HttpServletRequest r) {
        Actor a = c.actor(r);
        c.file(id).filter(x -> c.mine(a, x)).orElseThrow(() -> c.deny(a, "권한 회수", id, "소유자만 회수할 수 있음"));
        if (c.db.update("UPDATE shares SET revoked_at=? WHERE id=? AND file_id=? AND revoked_at=0", Seal.now(), sid, id) == 0)
            throw new Deny(404, "회수할 공유가 없습니다");
        c.audit.tryLog(a.s(), "권한 회수", id, "성공", "share=" + sid);
        return ResponseEntity.noContent().build();
    }

    // ---- 격리 파일과 이력 (보안감사) ----

    @GetMapping("/api/quarantine")
    public List<Map<String, Object>> quarantine(HttpServletRequest r) {
        Actor a = c.actor(r);
        if (!a.auditor()) throw c.deny(a, "격리 목록 조회", "", "격리 파일은 사내망의 보안감사만 볼 수 있음");
        List<Map<String, Object>> out = new ArrayList<>();
        for (var v : c.db.queryForList("SELECT v.id, v.file_id, v.ver_no, v.status, v.sha256, f.name, f.owner FROM versions v JOIN files f ON f.id=v.file_id WHERE v.status IN ('REJECTED','QUARANTINED') ORDER BY v.created_at DESC, v.ver_no DESC")) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("version_id", str(v, "id"));
            m.put("file_id", str(v, "file_id"));
            m.put("name", str(v, "name"));
            m.put("owner", str(v, "owner"));
            m.put("no", num(v, "ver_no"));
            m.put("reason", "REJECTED".equals(str(v, "status")) ? "반려" : "삭제");
            m.put("sha256", str(v, "sha256"));
            out.add(m);
        }
        return out;
    }

    @GetMapping("/api/quarantine/{vid}/content")
    public ResponseEntity<byte[]> quarantineContent(@PathVariable String vid, HttpServletRequest r) {
        Actor a = c.actor(r);
        if (!a.auditor()) throw c.deny(a, "격리 파일 열람", vid, "격리 파일은 사내망의 보안감사만 볼 수 있음");
        var v = c.version(vid).filter(x -> List.of("REJECTED", "QUARANTINED").contains(str(x, "status"))).orElseThrow(() -> new Deny(404, "격리된 버전이 아닙니다"));
        FileRow f = c.file(str(v, "file_id")).orElseThrow(() -> new Deny(404, "파일 정보가 없습니다"));
        c.audit.log(a.s(), "격리 파일 열람", vid, "성공", "file=" + f.id());
        // 격리 파일은 화면 열람만 된다. 다운로드 경로는 없다.
        return render(c.grant(a, "quarantine_read", f, vid, str(v, "sha256"), ""), f.name(), false);
    }

    @GetMapping({"/api/audit", "/api/audit/verify"})
    public ResponseEntity<byte[]> audit(HttpServletRequest r) {
        Actor a = c.actor(r);
        if (!a.auditor()) throw c.deny(a, "이력 조회", "", "이력은 사내망의 보안감사만 조회할 수 있음");
        String path = r.getRequestURI().endsWith("/verify") ? "/verify" : "/events" + (r.getQueryString() == null ? "" : "?" + r.getQueryString());
        Http.Resp resp = Http.send("GET", c.auditUrl + path, null, null);
        return ResponseEntity.status(resp.status()).contentType(MediaType.APPLICATION_JSON).header("Cache-Control", "no-store").body(resp.body());
    }
}
