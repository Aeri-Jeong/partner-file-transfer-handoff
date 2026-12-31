package pft.core;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import pft.common.Deny;
import pft.common.Http;
import pft.common.Seal;
import pft.common.Seal.*;
import pft.core.Core.Actor;
import pft.core.Core.FileRow;

import java.time.Instant;
import java.util.*;

import static pft.core.Core.num;
import static pft.core.Core.str;

/** 반출: 신청 → 검사 → 결재 → 잠금 처리 → 반출구. */
@RestController
@ConditionalOnProperty(name = "pft.role", havingValue = "core")
public class ExportsController {
    private final Core c;
    private final FilesController files;

    public ExportsController(Core c, FilesController files) {
        this.c = c;
        this.files = files;
    }

    record Export(String id, String fileId, String versionId, String sha256, String tenant, String requester, String approver,
                  List<String> recipients, String reason, long expiresAt, int maxDownloads, String status, String scan,
                  String approval, String drm, String note) {
        Map<String, Object> view(String fileName) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id);
            m.put("file_id", fileId);
            m.put("file_name", fileName);
            m.put("version_id", versionId);
            m.put("requester", requester);
            m.put("approver", approver);
            m.put("recipients", recipients);
            m.put("reason", reason);
            m.put("expires_at", expiresAt);
            m.put("max_downloads", maxDownloads);
            m.put("status", status);
            m.put("comment", note);
            return m;
        }
    }

    private Optional<Export> export(String id) {
        return c.db.queryForList("SELECT * FROM exports WHERE id=?", id).stream().findFirst().map(r -> {
            List<String> rec = new ArrayList<>();
            try {
                Seal.JSON.readTree(str(r, "recipients")).forEach(n -> rec.add(n.asText()));
            } catch (Exception ignored) {
            }
            return new Export(str(r, "id"), str(r, "file_id"), str(r, "version_id"), str(r, "sha256"), str(r, "tenant"), str(r, "requester"),
                    str(r, "approver"), rec, str(r, "reason"), num(r, "expires_at"), (int) num(r, "max_downloads"), str(r, "status"),
                    str(r, "scan_stamp"), str(r, "approval_stamp"), str(r, "drm_stamp"), str(r, "note"));
        });
    }

    private void set(String id, String status, String note) {
        c.db.update("UPDATE exports SET status=?, note=? WHERE id=?", status, note, id);
    }

    /** 반출을 신청한다. 신청 시점의 버전을 고정하고 반출용 검사를 다시 돌린다. */
    @PostMapping("/api/exports")
    public ResponseEntity<Map<String, String>> create(@RequestBody JsonNode q, HttpServletRequest r) throws Exception {
        Actor a = c.actor(r);
        String fileId = q.path("file_id").asText("");
        FileRow f = c.file(fileId).filter(x -> a.employee() && c.can(a, x, "export"))
                .orElseThrow(() -> c.deny(a, "반출 신청", fileId, "반출을 신청할 권한이 없음"));
        String reason = q.path("reason").asText("").trim(), approver = q.path("approver").asText("");
        int max = q.path("max_downloads").asInt(0);
        TreeSet<String> recipients = new TreeSet<>();
        q.path("recipients").forEach(n -> recipients.add(n.asText()));
        long exp;
        try {
            exp = Instant.parse(q.path("expires_at").asText()).getEpochSecond();
        } catch (Exception e) {
            exp = 0;
        }
        if (reason.isEmpty()) throw new Deny(400, "반출 사유는 필수입니다");
        if (recipients.isEmpty()) throw new Deny(400, "수신자는 필수입니다");
        if (exp <= Seal.now() || exp > Seal.now() + Core.MAX_EXPORT_DAYS * 86400L)
            throw new Deny(400, "유효기간은 필수이며 최대 " + Core.MAX_EXPORT_DAYS + "일입니다");
        if (max < 1 || max > Core.MAX_DOWNLOADS) throw new Deny(400, "다운로드 횟수는 1~" + Core.MAX_DOWNLOADS + "회입니다");
        if (approver.equals(a.s().sub())) throw new Deny(400, "본인이 신청한 건은 본인이 결재할 수 없습니다");
        if (!c.dir.usable(approver).map(u -> u.type().equals("employee")).orElse(false)) throw new Deny(400, "결재자는 재직 중인 임직원이어야 합니다");
        for (String id : recipients) {
            // 수신자는 이 공간의 대상 협력사 직원이어야 한다.
            if (!c.dir.usable(id).map(u -> u.type().equals("partner") && u.partner().equals(f.tenant())).orElse(false))
                throw new Deny(400, "수신자 " + id + " 는 이 공간의 대상 협력사 소속이 아닙니다");
        }
        var v = c.version(f.current()).orElseThrow(() -> new Deny(500, "현재 버전을 찾을 수 없음"));
        String id = Seal.newId("ex"), sha = str(v, "sha256");
        c.db.update("INSERT INTO exports(id, file_id, version_id, sha256, tenant, requester, approver, recipients, reason, expires_at, max_downloads, status, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                id, f.id(), f.current(), sha, f.tenant(), a.s().sub(), approver, Seal.JSON.writeValueAsString(recipients), reason, exp, max, "SCANNING", Seal.now());
        c.audit.tryLog(a.s(), "반출 신청", id, "성공", "file=" + f.id() + " version=" + f.current() + " 수신=" + String.join(",", recipients) + " 결재=" + approver);
        String version = f.current();
        c.pool.submit(() -> scanExport(a, f, id, version, sha));
        return ResponseEntity.status(201).body(Map.of("id", id, "status", "SCANNING"));
    }

    private void scanExport(Actor a, FileRow f, String id, String versionId, String sha) {
        FilesController.Scanned sc;
        try {
            sc = files.callScan(a, f, versionId, sha, "clean", "export", id);
        } catch (RuntimeException e) {
            set(id, "HOLD", "검사 보류: " + e.getMessage());
            c.audit.tryLog(a.s(), "반출 검사", id, "실패", "검사 보류: " + e.getMessage());
            return;
        }
        if ("pass".equals(sc.stamp().result())) {
            c.db.update("UPDATE exports SET status='PENDING_APPROVAL', scan_stamp=? WHERE id=? AND status='SCANNING'", sc.token(), id);
            c.audit.tryLog(a.s(), "반출 검사", id, "성공", "pass");
        } else {
            // 반출이 반려돼도 사내 파일은 정상 상태로 남는다.
            c.db.update("UPDATE exports SET status='REJECTED', note=? WHERE id=? AND status='SCANNING'", "보안검사 반려: " + sc.stamp().reason(), id);
            c.audit.tryLog(a.s(), "반출 검사", id, "성공", "fail: " + sc.stamp().reason());
        }
    }

    /** 결재를 결재 시스템에 넘기고, 승인되면 잠금(DRM) 처리까지 진행한다. */
    @PostMapping("/api/exports/{id}/decision")
    public Map<String, String> decide(@PathVariable String id, @RequestBody JsonNode q, HttpServletRequest r) {
        Actor a = c.actor(r);
        Export e = export(id).filter(x -> a.employee() && x.approver().equals(a.s().sub())).orElseThrow(() -> c.deny(a, "결재", id, "이 건의 결재자가 아님"));
        boolean approve = q.path("approve").asBoolean(false);
        String comment = q.path("comment").asText("");
        String approval = e.approval();
        if (e.status().equals("PENDING_APPROVAL")) {
            String req = Seal.sign(c.key, Kind.exportreq, new ExportReq(e.id(), e.versionId(), e.sha256(), e.tenant(), e.requester(), e.approver(),
                    e.recipients(), e.expiresAt(), e.maxDownloads(), Seal.now() + 120));
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("session", a.token());
            body.put("request", req);
            body.put("approve", approve);
            body.put("comment", comment);
            JsonNode out;
            try {
                out = Http.postJson(c.approvalUrl + "/decide", body);
            } catch (Deny d) {
                throw d.status == 403 ? d : new Deny(502, "결재 시스템에 연결할 수 없음");
            }
            if (!out.path("approved").asBoolean(false)) {
                set(id, "REJECTED", "결재 반려: " + comment);
                return Map.of("status", "REJECTED", "hint", "반출 대신 RBS 내부 공유로 전환할 수 있습니다");
            }
            approval = out.path("stamp").asText();
            c.db.update("UPDATE exports SET status='DRM', approval_stamp=?, note=? WHERE id=?", approval, comment, id);
        } else if (!e.status().equals("DRM_FAILED")) {
            throw new Deny(409, "결재할 수 있는 상태가 아닙니다: " + e.status());
        } else if (!approve) {
            throw new Deny(409, "이미 승인된 건입니다. 회수는 신청자가 합니다");
        }
        FileRow f = c.file(e.fileId()).filter(x -> "ACTIVE".equals(x.status())).orElse(null);
        if (f == null) {
            set(id, "REVOKED", "원본 파일이 정상 상태가 아님");
            throw new Deny(409, "원본 파일이 정상 상태가 아닙니다");
        }
        try {
            String stamp = Http.postJson(c.drmUrl + "/protect", Map.of("grant", c.grant(a, "drm", f, e.versionId(), e.sha256(), e.id()),
                    "scan", e.scan(), "approval", approval)).path("stamp").asText();
            DrmStamp st = Seal.verify(c.keys.drm(), Kind.drm, stamp, DrmStamp.class);
            c.db.update("UPDATE exports SET status='RELEASED', drm_stamp=? WHERE id=?", stamp, id);
            c.audit.tryLog(a.s(), "DRM 적용", id, "성공", "반출본 sha256=" + st.outSha256());
        } catch (RuntimeException ex) {
            set(id, "DRM_FAILED", "DRM 적용 실패: " + ex.getMessage());
            c.audit.tryLog(a.s(), "DRM 적용", id, "실패", ex.getMessage());
            throw new Deny(502, "DRM 적용에 실패했습니다. 다시 시도해 주세요");
        }
        return Map.of("status", "RELEASED");
    }

    @PostMapping("/api/exports/{id}/revoke")
    public ResponseEntity<Void> revoke(@PathVariable String id, HttpServletRequest r) {
        Actor a = c.actor(r);
        Export e = export(id).filter(x -> a.employee() && x.requester().equals(a.s().sub())).orElseThrow(() -> c.deny(a, "반출 회수", id, "신청자만 회수할 수 있음"));
        if (List.of("REJECTED", "EXPIRED", "REVOKED").contains(e.status())) throw new Deny(409, "이미 종료된 반출 건입니다");
        set(id, "REVOKED", "신청자 회수");
        c.audit.tryLog(a.s(), "반출 회수", id, "성공", "");
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/api/exports")
    public List<Map<String, Object>> list(@RequestParam(defaultValue = "requested") String box, HttpServletRequest r) {
        Actor a = c.actor(r);
        if ("partner".equals(a.s().utype())) box = "received";
        List<String> ids = switch (box) {
            case "approve" -> c.db.queryForList("SELECT id FROM exports WHERE approver=? ORDER BY created_at DESC, id", String.class, a.s().sub());
            case "received" -> c.db.queryForList("SELECT id FROM exports WHERE status='RELEASED' AND tenant=? ORDER BY created_at DESC, id", String.class, a.s().tenant());
            default -> c.db.queryForList("SELECT id FROM exports WHERE requester=? ORDER BY created_at DESC, id", String.class, a.s().sub());
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (String id : ids) {
            Export e = export(id).orElse(null);
            if (e == null) continue;
            if (box.equals("received") && (!e.recipients().contains(a.s().sub()) || Seal.now() > e.expiresAt())) continue;
            Map<String, Object> m = e.view(c.file(e.fileId()).map(FileRow::name).orElse(""));
            if (box.equals("received")) {
                m.put("downloaded", c.db.queryForList("SELECT cnt FROM export_downloads WHERE export_id=? AND user_id=?", Integer.class, id, a.s().sub())
                        .stream().findFirst().orElse(0));
            }
            out.add(m);
        }
        return out;
    }

    /** 반출구의 요청으로 회수·만료·횟수를 확인하고 한 번을 차감한 뒤 도장 묶음을 내준다. */
    @PostMapping("/internal/exports/{id}/consume")
    public synchronized Bundle consume(@PathVariable String id, @RequestBody JsonNode q) {
        String token = q.path("session").asText();
        Session s;
        try {
            s = Seal.verify(c.keys.idp(), Kind.session, token, Session.class);
        } catch (SealException e) {
            throw new Deny(401, "로그인이 필요합니다");
        }
        Actor a = new Actor(s, token);
        Export e = export(id).filter(x -> c.dir.usable(s.sub()).isPresent() && x.recipients().contains(s.sub()) && x.tenant().equals(s.tenant()))
                .orElseThrow(() -> c.deny(a, "반출 다운로드", id, "반출 건이 없거나 수신자가 아님"));
        if (!e.status().equals("RELEASED")) throw c.deny(a, "반출 다운로드", id, "받을 수 없는 상태: " + e.status());
        if (Seal.now() > e.expiresAt()) {
            set(id, "EXPIRED", "유효기간 만료");
            throw c.deny(a, "반출 다운로드", id, "유효기간이 지났음");
        }
        int used = c.db.queryForList("SELECT cnt FROM export_downloads WHERE export_id=? AND user_id=?", Integer.class, id, s.sub()).stream().findFirst().orElse(-1);
        if (used >= e.maxDownloads()) throw c.deny(a, "반출 다운로드", id, "다운로드 횟수를 모두 사용했음");
        if (used < 0) c.db.update("INSERT INTO export_downloads VALUES(?,?,1)", id, s.sub());
        else c.db.update("UPDATE export_downloads SET cnt=cnt+1 WHERE export_id=? AND user_id=?", id, s.sub());
        return new Bundle(e.scan(), e.approval(), e.drm());
    }
}
