// Package core 는 사무실이다. 권한을 판정하고, 공유·반출 업무를 처리하고, 허가서를 발급한다.
//
// 사무실은 파일을 보관하지 않고 파일 열쇠도 없다. 파일을 열려면 허가서를 들고
// 금고와 열쇠 보관소를 거쳐야 하며, 두 곳은 사무실의 판단을 다시 확인한다.
package core

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"pft/internal/audit"
	"pft/internal/directory"
	"pft/internal/httpx"
	"pft/internal/seal"
)

type Config struct {
	DB            *sql.DB
	Priv          ed25519.PrivateKey
	Keys          seal.Keyring
	Dir           *directory.Directory
	VaultURL      string
	ScanURL       string
	ViewURL       string
	DRMURL        string
	ApprovalURL   string
	AuditURL      string
	Audit         *audit.Client
	MaxUpload     int64 // 바이트
	MaxExportDays int   // 반출 유효기간 최대값(일)
	MaxDownloads  int   // 반출 다운로드 횟수 최대값
}

type Core struct {
	cfg Config
	db  *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS spaces(id TEXT PRIMARY KEY, name TEXT NOT NULL, owner TEXT NOT NULL, partner_id TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, space_id TEXT NOT NULL, name TEXT NOT NULL, owner TEXT NOT NULL, status TEXT NOT NULL, current_version TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS versions(id TEXT PRIMARY KEY, file_id TEXT NOT NULL, no INTEGER NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL, created_by TEXT NOT NULL, method TEXT NOT NULL, status TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, version_id TEXT NOT NULL, purpose TEXT NOT NULL, export_id TEXT NOT NULL, result TEXT NOT NULL, reason TEXT NOT NULL, engine TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS shares(id TEXT PRIMARY KEY, file_id TEXT NOT NULL, user_id TEXT NOT NULL, perms TEXT NOT NULL, expires_at INTEGER NOT NULL, active INTEGER NOT NULL, created_by TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS exports(id TEXT PRIMARY KEY, file_id TEXT NOT NULL, version_id TEXT NOT NULL, sha256 TEXT NOT NULL, tenant TEXT NOT NULL, requester TEXT NOT NULL, approver TEXT NOT NULL, recipients TEXT NOT NULL, reason TEXT NOT NULL, expires_at INTEGER NOT NULL, max_downloads INTEGER NOT NULL, status TEXT NOT NULL, scan_stamp TEXT NOT NULL DEFAULT '', approval_stamp TEXT NOT NULL DEFAULT '', drm_stamp TEXT NOT NULL DEFAULT '', comment TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS export_downloads(export_id TEXT NOT NULL, user_id TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(export_id, user_id));
`

func New(cfg Config) (*Core, error) {
	if cfg.MaxUpload == 0 {
		cfg.MaxUpload = 64 << 20
	}
	if cfg.MaxExportDays == 0 {
		cfg.MaxExportDays = 30
	}
	if cfg.MaxDownloads == 0 {
		cfg.MaxDownloads = 5
	}
	if _, err := cfg.DB.Exec(schema); err != nil {
		return nil, err
	}
	c := &Core{cfg: cfg, db: cfg.DB}
	// 검사 도중 재시작된 건은 '검사 보류'로 둔다. 통과로 넘어가는 일은 없다.
	_, _ = c.db.Exec(`UPDATE versions SET status='HOLD' WHERE status='SCANNING'`)
	_, _ = c.db.Exec(`UPDATE files SET status='HOLD' WHERE status='SCANNING'`)
	_, _ = c.db.Exec(`UPDATE exports SET status='HOLD' WHERE status='SCANNING'`)
	return c, nil
}

// actor 는 요청을 보낸 사람과 그 세션 원문이다.
type actor struct {
	s   seal.Session
	tok string
}

func (a actor) employee() bool { return a.s.UType == "employee" && a.s.Zone == "internal" }

type handler func(w http.ResponseWriter, r *http.Request, a actor)

// auth 는 로비가 붙여 준 세션을 사무실이 직접 다시 검증한다.
func (c *Core) auth(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var s seal.Session
		tok := r.Header.Get("X-Session")
		if err := seal.Verify(c.cfg.Keys.IDP, seal.KSession, tok, &s); err != nil {
			httpx.Fail(w, 401, "로그인이 필요합니다")
			return
		}
		// 퇴직·계약 종료는 세션이 남아 있어도 즉시 반영한다.
		if _, ok := c.cfg.Dir.Usable(s.Sub, time.Now()); !ok {
			httpx.Fail(w, 401, "사용할 수 없는 계정입니다")
			return
		}
		// 사외에서 로그인한 협력사는 받은 반출 목록만 볼 수 있다. 파일은 반출구로만 받는다.
		if s.Zone == "external" && !(r.Method == "GET" && (r.URL.Path == "/api/me" || r.URL.Path == "/api/exports")) {
			httpx.Fail(w, 403, "사외에서는 반출 파일 수신만 할 수 있습니다")
			return
		}
		h(w, r, actor{s, tok})
	}
}

func (c *Core) API() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("GET /api/me", c.auth(func(w http.ResponseWriter, r *http.Request, a actor) {
		httpx.JSON(w, 200, map[string]any{"id": a.s.Sub, "name": a.s.Name, "type": a.s.UType, "partner": a.s.Tenant, "roles": a.s.Roles, "zone": a.s.Zone})
	}))
	mux.HandleFunc("POST /api/spaces", c.auth(c.createSpace))
	mux.HandleFunc("GET /api/spaces", c.auth(c.listSpaces))
	mux.HandleFunc("POST /api/files", c.auth(c.upload))
	mux.HandleFunc("GET /api/files", c.auth(c.listFiles))
	mux.HandleFunc("GET /api/files/{id}", c.auth(c.getFile))
	mux.HandleFunc("DELETE /api/files/{id}", c.auth(c.deleteFile))
	mux.HandleFunc("GET /api/files/{id}/content", c.auth(c.content))
	mux.HandleFunc("POST /api/files/{id}/versions", c.auth(c.newVersion))
	mux.HandleFunc("POST /api/files/{id}/rescan", c.auth(c.rescan))
	mux.HandleFunc("POST /api/files/{id}/shares", c.auth(c.addShare))
	mux.HandleFunc("DELETE /api/files/{id}/shares/{sid}", c.auth(c.revokeShare))
	mux.HandleFunc("POST /api/exports", c.auth(c.createExport))
	mux.HandleFunc("GET /api/exports", c.auth(c.listExports))
	mux.HandleFunc("POST /api/exports/{id}/decision", c.auth(c.decide))
	mux.HandleFunc("POST /api/exports/{id}/revoke", c.auth(c.revokeExport))
	mux.HandleFunc("GET /api/quarantine", c.auth(c.listQuarantine))
	mux.HandleFunc("GET /api/quarantine/{vid}/content", c.auth(c.quarantineContent))
	mux.HandleFunc("GET /api/audit", c.auth(c.auditQuery))
	mux.HandleFunc("GET /api/audit/verify", c.auth(c.auditQuery))
	return mux
}

// Internal 은 반출구만 부르는 내부 주소다(네트워크 정책으로 반출구에만 연다).
func (c *Core) Internal() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/exports/{id}/consume", c.consume)
	return mux
}

func (c *Core) log(ctx context.Context, a actor, action, target, result, detail string) error {
	return c.cfg.Audit.Log(context.WithoutCancel(ctx), audit.By(a.s, action, target, result, detail))
}

// deny 는 거부를 기록하고 응답한다.
func (c *Core) deny(w http.ResponseWriter, r *http.Request, a actor, action, target, why string) {
	_ = c.log(r.Context(), a, action, target, "차단", why)
	httpx.Fail(w, 403, why)
}

// grant 는 2분짜리 허가서를 발급한다.
func (c *Core) grant(a actor, action string, f fileRow, vid, sha, exportID string) string {
	return seal.Sign(c.cfg.Priv, seal.KGrant, seal.Grant{Session: a.tok, Action: action, FileID: f.ID, VersionID: vid,
		Tenant: f.Tenant, SHA256: sha, ExportID: exportID, Exp: time.Now().Add(2 * time.Minute).Unix(), JTI: seal.NewID("g")})
}

// ---- 자료 ----

type fileRow struct {
	ID, SpaceID, Name, Owner, Status, Current string
	Created                                   int64
	Tenant                                    string // 공간의 협력사. 열쇠 구분에 쓴다
}

var errNotFound = errors.New("not found")

func (c *Core) file(id string) (fileRow, error) {
	var f fileRow
	err := c.db.QueryRow(`SELECT f.id, f.space_id, f.name, f.owner, f.status, f.current_version, f.created_at, s.partner_id
		FROM files f JOIN spaces s ON s.id=f.space_id WHERE f.id=?`, id).
		Scan(&f.ID, &f.SpaceID, &f.Name, &f.Owner, &f.Status, &f.Current, &f.Created, &f.Tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return f, errNotFound
	}
	return f, err
}

type versionRow struct {
	ID, FileID, SHA256, CreatedBy, Method, Status string
	No                                            int
	Size, Created                                 int64
}

func (c *Core) version(id string) (versionRow, error) {
	var v versionRow
	err := c.db.QueryRow(`SELECT id, file_id, no, sha256, size, created_by, method, status, created_at FROM versions WHERE id=?`, id).
		Scan(&v.ID, &v.FileID, &v.No, &v.SHA256, &v.Size, &v.CreatedBy, &v.Method, &v.Status, &v.Created)
	if errors.Is(err, sql.ErrNoRows) {
		return v, errNotFound
	}
	return v, err
}

// ---- 권한 엔진 (첫 번째 자물쇠) ----

var allPerms = []string{"view", "edit", "download", "share", "export"}

// can 은 사용자 유형, 접속 경로, 파일 권한을 함께 판정한다. 허용 조건에 맞지 않으면 전부 거부다.
// 관리 권한(시스템관리, 보안감사)은 파일 권한을 만들지 않는다.
func (c *Core) can(a actor, f fileRow, perm string) bool {
	if f.Status != "ACTIVE" {
		return false
	}
	switch a.s.UType {
	case "employee":
		if a.s.Zone != "internal" {
			return false
		}
		if f.Owner == a.s.Sub {
			return true
		}
	case "partner":
		// 협력사는 지정 장소에서, 자기 회사 공간의 파일만, 열람·편집·다운로드까지만.
		if a.s.Zone != "rbs" || a.s.Tenant == "" || a.s.Tenant != f.Tenant {
			return false
		}
		if perm == "share" || perm == "export" {
			return false
		}
	default:
		return false
	}
	rows, err := c.db.Query(`SELECT perms FROM shares WHERE file_id=? AND user_id=? AND active=1 AND revoked_at=0 AND expires_at>?`,
		f.ID, a.s.Sub, time.Now().Unix())
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if rows.Scan(&p) != nil {
			return false
		}
		have := strings.Split(p, ",")
		if slices.Contains(have, perm) {
			return true
		}
		// 편집과 다운로드는 열람을 포함한다.
		if perm == "view" && (slices.Contains(have, "edit") || slices.Contains(have, "download")) {
			return true
		}
	}
	return false
}

// ---- 공간 ----

func (c *Core) createSpace(w http.ResponseWriter, r *http.Request, a actor) {
	var q struct {
		Name      string `json:"name"`
		PartnerID string `json:"partner_id"`
	}
	if !httpx.ReadJSON(w, r, &q) {
		return
	}
	if !a.employee() {
		c.deny(w, r, a, "공간 생성", "", "공간은 사내망의 임직원만 만들 수 있음")
		return
	}
	if _, ok := c.cfg.Dir.Partner(q.PartnerID); !ok || strings.TrimSpace(q.Name) == "" {
		httpx.Fail(w, 400, "공간 이름과 등록된 대상 협력사가 필요합니다")
		return
	}
	id := seal.NewID("sp")
	if _, err := c.db.Exec(`INSERT INTO spaces VALUES(?,?,?,?,?)`, id, q.Name, a.s.Sub, q.PartnerID, time.Now().Unix()); err != nil {
		httpx.Fail(w, 500, "저장 실패")
		return
	}
	_ = c.log(r.Context(), a, "공간 생성", id, "성공", q.Name+" / "+q.PartnerID)
	httpx.JSON(w, 201, map[string]string{"id": id})
}

func (c *Core) listSpaces(w http.ResponseWriter, r *http.Request, a actor) {
	q, arg := `SELECT id, name, owner, partner_id FROM spaces WHERE owner=?`, a.s.Sub
	if a.s.UType == "partner" {
		q, arg = `SELECT id, name, owner, partner_id FROM spaces WHERE partner_id=?`, a.s.Tenant
	}
	rows, err := c.db.Query(q, arg)
	if err != nil {
		httpx.Fail(w, 500, "조회 실패")
		return
	}
	defer rows.Close()
	out := []map[string]string{}
	for rows.Next() {
		var id, name, owner, pid string
		_ = rows.Scan(&id, &name, &owner, &pid)
		out = append(out, map[string]string{"id": id, "name": name, "owner": owner, "partner_id": pid})
	}
	httpx.JSON(w, 200, out)
}

// ---- 이력 조회 (보안감사) ----

func (c *Core) auditQuery(w http.ResponseWriter, r *http.Request, a actor) {
	if !a.employee() || !a.s.Has("auditor") {
		c.deny(w, r, a, "이력 조회", "", "이력은 사내망의 보안감사만 조회할 수 있음")
		return
	}
	path := "/events?" + r.URL.RawQuery
	if strings.HasSuffix(r.URL.Path, "/verify") {
		path = "/verify"
	}
	resp, err := httpx.Do(r.Context(), "GET", c.cfg.AuditURL+path, nil, nil)
	if err != nil {
		httpx.Fail(w, 502, "이력 저장소에 연결할 수 없음")
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			_, _ = w.Write(buf[:n])
		}
		if err != nil {
			return
		}
	}
}
