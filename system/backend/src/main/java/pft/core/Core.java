package pft.core;

import jakarta.servlet.http.HttpServletRequest;
import org.h2.jdbcx.JdbcDataSource;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import pft.Props;
import pft.common.*;
import pft.common.Seal.Grant;
import pft.common.Seal.Kind;
import pft.common.Seal.Session;

import java.security.PrivateKey;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * 사무실. 권한을 판정하고, 공유·반출 업무를 처리하고, 허가서를 발급한다.
 *
 * 사무실은 파일을 보관하지 않고 파일 열쇠도 없다. 파일을 열려면 허가서를 들고 금고와 열쇠 보관소를
 * 거쳐야 하며, 두 곳은 사무실의 판단을 다시 확인한다.
 */
@Component
@ConditionalOnProperty(name = "pft.role", havingValue = "core")
public class Core {
    static final long MAX_UPLOAD = 64L << 20;
    static final int MAX_EXPORT_DAYS = 30; // 반출 유효기간 최대값(일). 보안팀 확정 전 임시값
    static final int MAX_DOWNLOADS = 5;    // 반출 다운로드 횟수 최대값. 보안팀 확정 전 임시값
    static final List<String> PERMS = List.of("view", "edit", "download", "share", "export");

    private static final String[] SCHEMA = {
            "CREATE TABLE IF NOT EXISTS spaces(id VARCHAR PRIMARY KEY, name VARCHAR NOT NULL, owner VARCHAR NOT NULL, partner_id VARCHAR NOT NULL, created_at BIGINT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS files(id VARCHAR PRIMARY KEY, space_id VARCHAR NOT NULL, name VARCHAR NOT NULL, owner VARCHAR NOT NULL, status VARCHAR NOT NULL, current_version VARCHAR DEFAULT '' NOT NULL, created_at BIGINT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS versions(id VARCHAR PRIMARY KEY, file_id VARCHAR NOT NULL, ver_no INT NOT NULL, sha256 VARCHAR NOT NULL, size_bytes BIGINT NOT NULL, created_by VARCHAR NOT NULL, method VARCHAR NOT NULL, status VARCHAR NOT NULL, created_at BIGINT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS scans(id BIGINT AUTO_INCREMENT PRIMARY KEY, version_id VARCHAR NOT NULL, purpose VARCHAR NOT NULL, export_id VARCHAR NOT NULL, result VARCHAR NOT NULL, reason VARCHAR NOT NULL, engine VARCHAR NOT NULL, scanned_at BIGINT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS shares(id VARCHAR PRIMARY KEY, file_id VARCHAR NOT NULL, user_id VARCHAR NOT NULL, perms VARCHAR NOT NULL, expires_at BIGINT NOT NULL, active INT NOT NULL, created_by VARCHAR NOT NULL, created_at BIGINT NOT NULL, revoked_at BIGINT DEFAULT 0 NOT NULL)",
            "CREATE TABLE IF NOT EXISTS exports(id VARCHAR PRIMARY KEY, file_id VARCHAR NOT NULL, version_id VARCHAR NOT NULL, sha256 VARCHAR NOT NULL, tenant VARCHAR NOT NULL, requester VARCHAR NOT NULL, approver VARCHAR NOT NULL, recipients VARCHAR NOT NULL, reason VARCHAR NOT NULL, expires_at BIGINT NOT NULL, max_downloads INT NOT NULL, status VARCHAR NOT NULL, scan_stamp VARCHAR DEFAULT '' NOT NULL, approval_stamp VARCHAR DEFAULT '' NOT NULL, drm_stamp VARCHAR DEFAULT '' NOT NULL, note VARCHAR DEFAULT '' NOT NULL, created_at BIGINT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS export_downloads(export_id VARCHAR NOT NULL, user_id VARCHAR NOT NULL, cnt INT NOT NULL, PRIMARY KEY(export_id, user_id))",
    };

    final JdbcTemplate db;
    final PrivateKey key;
    final Seal.Keyring keys;
    final Directory dir;
    final Audit audit;
    final String vaultUrl, scanUrl, viewUrl, drmUrl, approvalUrl, auditUrl;
    final ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor();

    public Core(Props p) {
        JdbcDataSource ds = new JdbcDataSource();
        ds.setURL(Props.must("db-url", p.dbUrl()));
        db = new JdbcTemplate(new org.springframework.jdbc.datasource.SingleConnectionDataSource(connect(ds), true));
        for (String s : SCHEMA) db.execute(s);
        // 검사 도중 재시작된 건은 '검사 보류'로 둔다. 통과로 넘어가는 일은 없다.
        db.update("UPDATE versions SET status='HOLD' WHERE status='SCANNING'");
        db.update("UPDATE files SET status='HOLD' WHERE status='SCANNING'");
        db.update("UPDATE exports SET status='HOLD' WHERE status='SCANNING'");
        key = p.privateKey();
        keys = p.keyring();
        dir = Directory.load(Props.must("directory-file", p.directoryFile()));
        audit = p.audit();
        auditUrl = p.auditUrl();
        vaultUrl = Props.must("vault-url", p.vaultUrl());
        scanUrl = Props.must("scan-url", p.scanUrl());
        viewUrl = Props.must("view-url", p.viewUrl());
        drmUrl = Props.must("drm-url", p.drmUrl());
        approvalUrl = Props.must("approval-url", p.approvalUrl());
    }

    private static java.sql.Connection connect(JdbcDataSource ds) {
        try {
            return ds.getConnection();
        } catch (java.sql.SQLException e) {
            throw new IllegalStateException("DB 연결 실패", e);
        }
    }

    /** 요청을 보낸 사람과 그 세션 원문. */
    record Actor(Session s, String token) {
        boolean employee() { return "employee".equals(s.utype()) && "internal".equals(s.zone()); }
        boolean auditor() { return employee() && s.has("auditor"); }
    }

    /** 로비가 붙여 준 세션을 사무실이 직접 다시 검증한다. */
    Actor actor(HttpServletRequest r) {
        String token = r.getHeader("X-Session");
        Session s;
        try {
            s = Seal.verify(keys.idp(), Kind.session, token, Session.class);
        } catch (Seal.SealException e) {
            throw new Deny(401, "로그인이 필요합니다");
        }
        // 퇴직·계약 종료는 세션이 남아 있어도 즉시 반영한다.
        if (dir.usable(s.sub()).isEmpty()) throw new Deny(401, "사용할 수 없는 계정입니다");
        // 사외에서 로그인한 협력사는 받은 반출 목록만 볼 수 있다. 파일은 반출구로만 받는다.
        String path = r.getRequestURI();
        if ("external".equals(s.zone()) && !("GET".equals(r.getMethod()) && (path.equals("/api/me") || path.equals("/api/exports"))))
            throw new Deny(403, "사외에서는 반출 파일 수신만 할 수 있습니다");
        return new Actor(s, token);
    }

    Deny deny(Actor a, String action, String target, String why) {
        audit.tryLog(a.s(), action, target, "차단", why);
        return new Deny(403, why);
    }

    /** 2분짜리 허가서를 발급한다. */
    String grant(Actor a, String action, FileRow f, String versionId, String sha, String exportId) {
        return Seal.sign(key, Kind.grant, new Grant(a.token(), action, f.id(), versionId, f.tenant(), sha, exportId, Seal.now() + 120, Seal.newId("g")));
    }

    // ---- 자료 ----

    /** tenant 는 공간의 대상 협력사. 열쇠 구분에 쓴다. */
    record FileRow(String id, String spaceId, String name, String owner, String status, String current, String tenant) {
        Map<String, Object> view() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id);
            m.put("name", name);
            m.put("owner", owner);
            m.put("status", status);
            m.put("space_id", spaceId);
            m.put("partner_id", tenant);
            m.put("current_version", current);
            return m;
        }
    }

    static String str(Map<String, Object> row, String col) { return String.valueOf(row.get(col)); }

    static long num(Map<String, Object> row, String col) { return ((Number) row.get(col)).longValue(); }

    Optional<FileRow> file(String id) {
        return db.queryForList("SELECT f.*, s.partner_id FROM files f JOIN spaces s ON s.id=f.space_id WHERE f.id=?", id).stream().findFirst()
                .map(r -> new FileRow(str(r, "id"), str(r, "space_id"), str(r, "name"), str(r, "owner"), str(r, "status"),
                        str(r, "current_version"), str(r, "partner_id")));
    }

    Optional<Map<String, Object>> version(String id) {
        return db.queryForList("SELECT * FROM versions WHERE id=?", id).stream().findFirst();
    }

    // ---- 권한 엔진 (첫 번째 자물쇠) ----

    /**
     * 사용자 유형, 접속 경로, 파일 권한을 함께 판정한다. 허용 조건에 맞지 않으면 전부 거부다.
     * 관리 권한(시스템관리, 보안감사)은 파일 권한을 만들지 않는다.
     */
    boolean can(Actor a, FileRow f, String perm) {
        if (!"ACTIVE".equals(f.status())) return false;
        Session s = a.s();
        switch (s.utype()) {
            case "employee" -> {
                if (!"internal".equals(s.zone())) return false;
                if (f.owner().equals(s.sub())) return true;
            }
            case "partner" -> {
                // 협력사는 지정 장소에서, 자기 회사 공간의 파일만, 열람·편집·다운로드까지만.
                if (!"rbs".equals(s.zone()) || s.tenant() == null || s.tenant().isEmpty() || !s.tenant().equals(f.tenant())) return false;
                if (perm.equals("share") || perm.equals("export")) return false;
            }
            default -> {
                return false;
            }
        }
        for (String perms : db.queryForList("SELECT perms FROM shares WHERE file_id=? AND user_id=? AND active=1 AND revoked_at=0 AND expires_at>?",
                String.class, f.id(), s.sub(), Seal.now())) {
            List<String> have = List.of(perms.split(","));
            if (have.contains(perm)) return true;
            // 편집과 다운로드는 열람을 포함한다.
            if (perm.equals("view") && (have.contains("edit") || have.contains("download"))) return true;
        }
        return false;
    }

    boolean mine(Actor a, FileRow f) { return a.employee() && f.owner().equals(a.s().sub()) && !"DELETED".equals(f.status()); }
}
