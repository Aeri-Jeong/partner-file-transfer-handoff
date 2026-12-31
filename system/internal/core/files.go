package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"pft/internal/httpx"
	"pft/internal/seal"
)

type shareReq struct {
	UserID    string   `json:"user_id"`
	Perms     []string `json:"perms"`
	ExpiresAt string   `json:"expires_at"` // RFC3339. 만료일 없는 권한은 만들 수 없다
}

// checkShare 는 공유 요청이 정책에 맞는지 본다.
func (c *Core) checkShare(f fileRow, q shareReq) (int64, error) {
	u, ok := c.cfg.Dir.Usable(q.UserID, time.Now())
	if !ok {
		return 0, errors.New("공유 대상이 유효한 사용자가 아님")
	}
	if u.ID == f.Owner {
		return 0, errors.New("소유자에게는 공유할 필요가 없음")
	}
	if len(q.Perms) == 0 {
		return 0, errors.New("권한을 하나 이상 지정해야 함")
	}
	for _, p := range q.Perms {
		if !slices.Contains(allPerms, p) {
			return 0, fmt.Errorf("알 수 없는 권한 %q", p)
		}
		if u.Type == "partner" && (p == "share" || p == "export") {
			return 0, errors.New("협력사에는 열람·편집·다운로드 권한만 줄 수 있음")
		}
	}
	// 협력사 사이의 벽: A사 공간의 파일은 A사 사람에게만 공유할 수 있다.
	if u.Type == "partner" && u.Partner != f.Tenant {
		return 0, errors.New("이 공간의 대상 협력사 소속이 아닌 사용자")
	}
	exp, err := time.Parse(time.RFC3339, q.ExpiresAt)
	if err != nil || !exp.After(time.Now()) {
		return 0, errors.New("만료일은 필수이며 미래여야 함")
	}
	return exp.Unix(), nil
}

func (c *Core) readUpload(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, c.cfg.MaxUpload+1<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		httpx.Fail(w, 400, "업로드 형식 오류 또는 파일이 너무 큼")
		return "", nil, false
	}
	fh, hdr, err := r.FormFile("file")
	if err != nil {
		httpx.Fail(w, 400, "file 항목이 필요합니다")
		return "", nil, false
	}
	defer fh.Close()
	data, err := io.ReadAll(io.LimitReader(fh, c.cfg.MaxUpload+1))
	if err != nil || int64(len(data)) > c.cfg.MaxUpload || len(data) == 0 {
		httpx.Fail(w, 413, "빈 파일이거나 허용 크기를 넘음")
		return "", nil, false
	}
	return hdr.Filename, data, true
}

// store 는 새 버전을 금고의 검사 대기 칸에 넣는다.
func (c *Core) store(ctx context.Context, a actor, f fileRow, vid string, data []byte) (string, error) {
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	resp, err := httpx.Do(ctx, "PUT", c.cfg.VaultURL+"/blobs/pending/"+vid,
		map[string]string{"X-Grant": c.grant(a, "store", f, vid, sha, "")}, bytes.NewReader(data))
	if err != nil {
		return sha, err
	}
	if err := httpx.Check(resp); err != nil {
		return sha, err
	}
	resp.Body.Close()
	return sha, nil
}

func (c *Core) upload(w http.ResponseWriter, r *http.Request, a actor) {
	if !a.employee() {
		c.deny(w, r, a, "업로드", "", "새 파일은 사내망의 임직원만 올릴 수 있음")
		return
	}
	name, data, ok := c.readUpload(w, r)
	if !ok {
		return
	}
	f := fileRow{ID: seal.NewID("f"), SpaceID: r.FormValue("space_id"), Name: name, Owner: a.s.Sub, Status: "SCANNING"}
	var spOwner string
	if err := c.db.QueryRow(`SELECT owner, partner_id FROM spaces WHERE id=?`, f.SpaceID).Scan(&spOwner, &f.Tenant); err != nil || spOwner != a.s.Sub {
		c.deny(w, r, a, "업로드", f.SpaceID, "본인 소유의 공간에만 올릴 수 있음")
		return
	}
	// 공유 대상은 업로드할 때 함께 지정하고, 검사 통과 후에야 활성화된다.
	var shares []shareReq
	if s := r.FormValue("shares"); s != "" {
		if json.Unmarshal([]byte(s), &shares) != nil {
			httpx.Fail(w, 400, "shares 형식 오류")
			return
		}
	}
	exps := make([]int64, len(shares))
	for i, s := range shares {
		exp, err := c.checkShare(f, s)
		if err != nil {
			httpx.Fail(w, 400, err.Error())
			return
		}
		exps[i] = exp
	}
	vid := seal.NewID("v")
	sha, err := c.store(r.Context(), a, f, vid, data)
	if err != nil {
		httpx.Fail(w, 502, "금고에 저장하지 못함")
		return
	}
	now := time.Now().Unix()
	tx, err := c.db.Begin()
	if err != nil {
		httpx.Fail(w, 500, "저장 실패")
		return
	}
	defer tx.Rollback()
	_, e1 := tx.Exec(`INSERT INTO files(id, space_id, name, owner, status, created_at) VALUES(?,?,?,?,?,?)`, f.ID, f.SpaceID, f.Name, f.Owner, "SCANNING", now)
	_, e2 := tx.Exec(`INSERT INTO versions VALUES(?,?,?,?,?,?,?,?,?)`, vid, f.ID, 1, sha, len(data), a.s.Sub, "upload", "SCANNING", now)
	for i, s := range shares {
		if _, err := tx.Exec(`INSERT INTO shares(id, file_id, user_id, perms, expires_at, active, created_by, created_at) VALUES(?,?,?,?,?,0,?,?)`,
			seal.NewID("sh"), f.ID, s.UserID, strings.Join(s.Perms, ","), exps[i], a.s.Sub, now); err != nil {
			e1 = err
		}
	}
	if e1 != nil || e2 != nil || tx.Commit() != nil {
		httpx.Fail(w, 500, "저장 실패")
		return
	}
	_ = c.log(r.Context(), a, "업로드", f.ID, "성공", fmt.Sprintf("%s v1 sha256=%s", name, sha))
	go c.scanUpload(a, f, vid, sha)
	httpx.JSON(w, 201, map[string]string{"id": f.ID, "version_id": vid, "status": "SCANNING"})
}

func (c *Core) newVersion(w http.ResponseWriter, r *http.Request, a actor) {
	f, err := c.file(r.PathValue("id"))
	if err != nil || !c.can(a, f, "edit") {
		c.deny(w, r, a, "새 버전 저장", r.PathValue("id"), "편집 권한이 없음")
		return
	}
	_, data, ok := c.readUpload(w, r)
	if !ok {
		return
	}
	vid := seal.NewID("v")
	sha, err := c.store(r.Context(), a, f, vid, data)
	if err != nil {
		httpx.Fail(w, 502, "금고에 저장하지 못함")
		return
	}
	// 이전 버전은 지우지 않는다. 새 버전은 검사를 통과해야 현재 버전이 된다.
	if _, err := c.db.Exec(`INSERT INTO versions SELECT ?,?,COALESCE(MAX(no),0)+1,?,?,?,?,?,? FROM versions WHERE file_id=?`,
		vid, f.ID, sha, len(data), a.s.Sub, "upload", "SCANNING", time.Now().Unix(), f.ID); err != nil {
		httpx.Fail(w, 500, "저장 실패")
		return
	}
	_ = c.log(r.Context(), a, "새 버전 저장", f.ID, "성공", "version="+vid+" sha256="+sha)
	go c.scanUpload(a, f, vid, sha)
	httpx.JSON(w, 201, map[string]string{"id": f.ID, "version_id": vid, "status": "SCANNING"})
}

// callScan 은 검사실에 검사를 맡기고, 돌아온 도장을 검사실의 열쇠로 직접 확인한다.
func (c *Core) callScan(ctx context.Context, a actor, f fileRow, vid, sha, area, purpose, exportID string) (seal.ScanStamp, string, error) {
	var out struct{ Stamp string }
	var st seal.ScanStamp
	err := httpx.PostJSON(ctx, c.cfg.ScanURL+"/scan", nil, map[string]string{
		"grant": c.grant(a, "scan", f, vid, sha, exportID), "area": area, "purpose": purpose, "export_id": exportID, "name": f.Name}, &out)
	if err != nil {
		return st, "", err
	}
	if err := seal.Verify(c.cfg.Keys.Scan, seal.KScan, out.Stamp, &st); err != nil {
		return st, "", err
	}
	if st.VersionID != vid || st.SHA256 != sha || st.Purpose != purpose || st.ExportID != exportID {
		return st, "", errors.New("검사 도장이 요청한 대상과 다름")
	}
	_, _ = c.db.Exec(`INSERT INTO scans(version_id, purpose, export_id, result, reason, engine, at) VALUES(?,?,?,?,?,?,?)`,
		vid, purpose, exportID, st.Result, st.Reason, st.Engine, st.At)
	return st, out.Stamp, nil
}

// scanUpload 은 업로드 검사를 돌리고 결과에 따라 상태를 바꾼다.
// 통과 도장을 받아 금고가 정상 칸으로 옮긴 경우에만 '정상'이 된다. 그 밖의 모든 경우는 정상이 아니다.
func (c *Core) scanUpload(a actor, f fileRow, vid, sha string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	st, stamp, err := c.callScan(ctx, a, f, vid, sha, "pending", "upload", "")
	if err == nil {
		err = httpx.PostJSON(ctx, c.cfg.VaultURL+"/move", nil, map[string]string{"version_id": vid, "stamp": stamp}, nil)
	}
	switch {
	case err != nil:
		_, _ = c.db.Exec(`UPDATE versions SET status='HOLD' WHERE id=?`, vid)
		_, _ = c.db.Exec(`UPDATE files SET status='HOLD' WHERE id=? AND current_version=''`, f.ID)
		_ = c.log(ctx, a, "보안검사", vid, "실패", "검사 보류: "+err.Error())
	case st.Result == "pass":
		_, _ = c.db.Exec(`UPDATE versions SET status='ACTIVE' WHERE id=?`, vid)
		_, _ = c.db.Exec(`UPDATE files SET status='ACTIVE', current_version=? WHERE id=? AND status!='DELETED'`, vid, f.ID)
		_, _ = c.db.Exec(`UPDATE shares SET active=1 WHERE file_id=? AND revoked_at=0`, f.ID)
		_ = c.log(ctx, a, "보안검사", vid, "성공", "pass / "+st.Engine)
	default:
		_, _ = c.db.Exec(`UPDATE versions SET status='REJECTED' WHERE id=?`, vid)
		_, _ = c.db.Exec(`UPDATE files SET status='REJECTED' WHERE id=? AND current_version=''`, f.ID)
		_ = c.log(ctx, a, "보안검사", vid, "성공", "fail(반려·격리): "+st.Reason)
	}
}

func (c *Core) rescan(w http.ResponseWriter, r *http.Request, a actor) {
	f, err := c.file(r.PathValue("id"))
	if err != nil || !a.employee() || f.Owner != a.s.Sub {
		c.deny(w, r, a, "재검사", r.PathValue("id"), "소유자만 재검사를 요청할 수 있음")
		return
	}
	var vid, sha string
	if c.db.QueryRow(`SELECT id, sha256 FROM versions WHERE file_id=? AND status='HOLD' ORDER BY no DESC LIMIT 1`, f.ID).Scan(&vid, &sha) != nil {
		httpx.Fail(w, 409, "검사 보류 중인 버전이 없습니다")
		return
	}
	_, _ = c.db.Exec(`UPDATE versions SET status='SCANNING' WHERE id=?`, vid)
	_, _ = c.db.Exec(`UPDATE files SET status='SCANNING' WHERE id=? AND status='HOLD'`, f.ID)
	go c.scanUpload(a, f, vid, sha)
	httpx.JSON(w, 202, map[string]string{"version_id": vid, "status": "SCANNING"})
}

func (c *Core) listFiles(w http.ResponseWriter, r *http.Request, a actor) {
	rows, err := c.db.Query(`SELECT id FROM files WHERE owner=?1 UNION SELECT file_id FROM shares WHERE user_id=?1`, a.s.Sub)
	if err != nil {
		httpx.Fail(w, 500, "조회 실패")
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	out := []map[string]any{}
	for _, id := range ids {
		f, err := c.file(id)
		if err != nil {
			continue
		}
		// 소유자는 검사 중·반려 상태도 보지만, 그 밖의 사람에게는 정상 파일만 보인다.
		mine := a.employee() && f.Owner == a.s.Sub && f.Status != "DELETED"
		if mine || c.can(a, f, "view") {
			out = append(out, map[string]any{"id": f.ID, "name": f.Name, "owner": f.Owner, "status": f.Status, "space_id": f.SpaceID, "current_version": f.Current})
		}
	}
	httpx.JSON(w, 200, out)
}

func (c *Core) getFile(w http.ResponseWriter, r *http.Request, a actor) {
	f, err := c.file(r.PathValue("id"))
	mine := err == nil && a.employee() && f.Owner == a.s.Sub && f.Status != "DELETED"
	if err != nil || !(mine || c.can(a, f, "view")) {
		// 없는 파일과 권한 없는 파일을 구분해 알려 주지 않는다.
		c.deny(w, r, a, "파일 조회", r.PathValue("id"), "파일이 없거나 권한이 없음")
		return
	}
	out := map[string]any{"id": f.ID, "name": f.Name, "owner": f.Owner, "status": f.Status, "space_id": f.SpaceID, "current_version": f.Current}
	versions := []map[string]any{}
	rows, _ := c.db.Query(`SELECT v.id, v.no, v.sha256, v.size, v.created_by, v.status, v.created_at,
		COALESCE((SELECT reason FROM scans s WHERE s.version_id=v.id AND s.purpose='upload' ORDER BY s.id DESC LIMIT 1),'')
		FROM versions v WHERE v.file_id=? ORDER BY v.no`, f.ID)
	for rows != nil && rows.Next() {
		var id, sha, by, st, reason string
		var no int
		var size, at int64
		_ = rows.Scan(&id, &no, &sha, &size, &by, &st, &at, &reason)
		if mine || st == "ACTIVE" {
			versions = append(versions, map[string]any{"id": id, "no": no, "sha256": sha, "size": size, "created_by": by, "status": st, "created_at": at, "reject_reason": reason})
		}
	}
	if rows != nil {
		rows.Close()
	}
	out["versions"] = versions
	if mine {
		shares := []map[string]any{}
		rows, _ := c.db.Query(`SELECT id, user_id, perms, expires_at, active, revoked_at FROM shares WHERE file_id=?`, f.ID)
		for rows != nil && rows.Next() {
			var id, uid, perms string
			var exp, active, rev int64
			_ = rows.Scan(&id, &uid, &perms, &exp, &active, &rev)
			shares = append(shares, map[string]any{"id": id, "user_id": uid, "perms": strings.Split(perms, ","), "expires_at": exp, "active": active == 1 && rev == 0})
		}
		if rows != nil {
			rows.Close()
		}
		out["shares"] = shares
	}
	httpx.JSON(w, 200, out)
}

// render 는 검사실에 열람을 맡기고 결과를 사용자에게 전달한다.
func (c *Core) render(w http.ResponseWriter, r *http.Request, grant, name string, attach bool) error {
	resp, err := httpx.Do(r.Context(), "POST", c.cfg.ViewURL+"/render", map[string]string{"X-Grant": grant}, nil)
	if err != nil {
		return err
	}
	if err := httpx.Check(resp); err != nil {
		return err
	}
	defer resp.Body.Close()
	disp := "inline"
	if attach {
		disp = "attachment"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", disp+"; filename*=UTF-8''"+url.PathEscape(name))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Watermark", resp.Header.Get("X-Watermark"))
	_, err = io.Copy(w, resp.Body)
	return err
}

func (c *Core) content(w http.ResponseWriter, r *http.Request, a actor) {
	perm, action, label := "view", "read", "웹 열람"
	if r.URL.Query().Get("mode") == "download" {
		perm, action, label = "download", "download", "다운로드"
	}
	f, err := c.file(r.PathValue("id"))
	if err != nil || !c.can(a, f, perm) {
		c.deny(w, r, a, label, r.PathValue("id"), "파일이 없거나 권한이 없음")
		return
	}
	v, err := c.version(f.Current)
	if err != nil {
		httpx.Fail(w, 500, "현재 버전을 찾을 수 없음")
		return
	}
	if err := c.log(r.Context(), a, label, f.ID, "성공", "version="+v.ID); err != nil {
		httpx.Fail(w, 503, "이력을 남길 수 없어 중단")
		return
	}
	if err := c.render(w, r, c.grant(a, action, f, v.ID, v.SHA256, ""), f.Name, action == "download"); err != nil {
		_ = c.log(r.Context(), a, label, f.ID, "실패", err.Error())
		httpx.Fail(w, 403, "파일을 열 수 없음: "+err.Error())
	}
}

func (c *Core) deleteFile(w http.ResponseWriter, r *http.Request, a actor) {
	f, err := c.file(r.PathValue("id"))
	if err != nil || !a.employee() || f.Owner != a.s.Sub || f.Status == "DELETED" {
		c.deny(w, r, a, "삭제", r.PathValue("id"), "소유자만 삭제할 수 있음")
		return
	}
	now := time.Now().Unix()
	// 화면에서 사라지고 모든 공유가 회수된다. 원본과 전 버전은 격리 칸에 보관한다.
	_, _ = c.db.Exec(`UPDATE files SET status='DELETED' WHERE id=?`, f.ID)
	_, _ = c.db.Exec(`UPDATE shares SET revoked_at=? WHERE file_id=? AND revoked_at=0`, now, f.ID)
	_, _ = c.db.Exec(`UPDATE exports SET status='REVOKED' WHERE file_id=? AND status NOT IN ('REJECTED','EXPIRED','REVOKED')`, f.ID)
	rows, _ := c.db.Query(`SELECT id, sha256 FROM versions WHERE file_id=? AND status IN ('ACTIVE','HOLD','SCANNING')`, f.ID)
	type vs struct{ id, sha string }
	var list []vs
	for rows != nil && rows.Next() {
		var v vs
		_ = rows.Scan(&v.id, &v.sha)
		list = append(list, v)
	}
	if rows != nil {
		rows.Close()
	}
	failed := 0
	for _, v := range list {
		resp, err := httpx.Do(r.Context(), "POST", c.cfg.VaultURL+"/discard", map[string]string{"X-Grant": c.grant(a, "delete", f, v.id, v.sha, "")}, nil)
		if err == nil {
			err = httpx.Check(resp)
		}
		if err != nil {
			failed++
			continue
		}
		resp.Body.Close()
		_, _ = c.db.Exec(`UPDATE versions SET status='QUARANTINED' WHERE id=?`, v.id)
	}
	_ = c.log(r.Context(), a, "삭제", f.ID, "성공", fmt.Sprintf("격리 보관 %d건, 이동 실패 %d건", len(list)-failed, failed))
	w.WriteHeader(204)
}

// ---- 공유 ----

func (c *Core) addShare(w http.ResponseWriter, r *http.Request, a actor) {
	var q shareReq
	if !httpx.ReadJSON(w, r, &q) {
		return
	}
	f, err := c.file(r.PathValue("id"))
	owner := err == nil && a.employee() && f.Owner == a.s.Sub && f.Status != "DELETED" && f.Status != "REJECTED"
	if err != nil || !(owner || c.can(a, f, "share")) {
		c.deny(w, r, a, "권한 부여", r.PathValue("id"), "공유 권한이 없음")
		return
	}
	exp, err := c.checkShare(f, q)
	if err != nil {
		httpx.Fail(w, 400, err.Error())
		return
	}
	// 공유 권한자는 자기가 가진 것보다 넓은 권한을 줄 수 없다.
	if !owner {
		for _, p := range q.Perms {
			if !c.can(a, f, p) {
				c.deny(w, r, a, "권한 부여", f.ID, "본인에게 없는 권한은 줄 수 없음")
				return
			}
		}
	}
	id := seal.NewID("sh")
	active := 0
	if f.Status == "ACTIVE" {
		active = 1
	}
	if _, err := c.db.Exec(`INSERT INTO shares(id, file_id, user_id, perms, expires_at, active, created_by, created_at) VALUES(?,?,?,?,?,?,?,?)`,
		id, f.ID, q.UserID, strings.Join(q.Perms, ","), exp, active, a.s.Sub, time.Now().Unix()); err != nil {
		httpx.Fail(w, 500, "저장 실패")
		return
	}
	_ = c.log(r.Context(), a, "권한 부여", f.ID, "성공", fmt.Sprintf("%s ← %s, 만료 %s", q.UserID, strings.Join(q.Perms, ","), q.ExpiresAt))
	httpx.JSON(w, 201, map[string]string{"id": id})
}

func (c *Core) revokeShare(w http.ResponseWriter, r *http.Request, a actor) {
	f, err := c.file(r.PathValue("id"))
	if err != nil || !a.employee() || f.Owner != a.s.Sub {
		c.deny(w, r, a, "권한 회수", r.PathValue("id"), "소유자만 회수할 수 있음")
		return
	}
	res, _ := c.db.Exec(`UPDATE shares SET revoked_at=? WHERE id=? AND file_id=? AND revoked_at=0`, time.Now().Unix(), r.PathValue("sid"), f.ID)
	if n, _ := res.RowsAffected(); n == 0 {
		httpx.Fail(w, 404, "회수할 공유가 없습니다")
		return
	}
	_ = c.log(r.Context(), a, "권한 회수", f.ID, "성공", "share="+r.PathValue("sid"))
	w.WriteHeader(204)
}

// ---- 격리 파일 (보안감사) ----

func (c *Core) listQuarantine(w http.ResponseWriter, r *http.Request, a actor) {
	if !a.employee() || !a.s.Has("auditor") {
		c.deny(w, r, a, "격리 목록 조회", "", "격리 파일은 사내망의 보안감사만 볼 수 있음")
		return
	}
	rows, err := c.db.Query(`SELECT v.id, v.file_id, f.name, f.owner, v.no, v.status, v.sha256 FROM versions v JOIN files f ON f.id=v.file_id
		WHERE v.status IN ('REJECTED','QUARANTINED') ORDER BY v.created_at DESC`)
	if err != nil {
		httpx.Fail(w, 500, "조회 실패")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var vid, fid, name, owner, st, sha string
		var no int
		_ = rows.Scan(&vid, &fid, &name, &owner, &no, &st, &sha)
		reason := map[string]string{"REJECTED": "반려", "QUARANTINED": "삭제"}[st]
		out = append(out, map[string]any{"version_id": vid, "file_id": fid, "name": name, "owner": owner, "no": no, "reason": reason, "sha256": sha})
	}
	httpx.JSON(w, 200, out)
}

func (c *Core) quarantineContent(w http.ResponseWriter, r *http.Request, a actor) {
	vid := r.PathValue("vid")
	if !a.employee() || !a.s.Has("auditor") {
		c.deny(w, r, a, "격리 파일 열람", vid, "격리 파일은 사내망의 보안감사만 볼 수 있음")
		return
	}
	v, err := c.version(vid)
	if err != nil || (v.Status != "REJECTED" && v.Status != "QUARANTINED") {
		httpx.Fail(w, 404, "격리된 버전이 아닙니다")
		return
	}
	f, err := c.file(v.FileID)
	if err != nil {
		httpx.Fail(w, 404, "파일 정보가 없습니다")
		return
	}
	if err := c.log(r.Context(), a, "격리 파일 열람", vid, "성공", "file="+f.ID); err != nil {
		httpx.Fail(w, 503, "이력을 남길 수 없어 중단")
		return
	}
	// 격리 파일은 화면 열람만 된다. 다운로드 경로는 없다.
	if err := c.render(w, r, c.grant(a, "quarantine_read", f, v.ID, v.SHA256, ""), f.Name, false); err != nil {
		httpx.Fail(w, 403, "파일을 열 수 없음: "+err.Error())
	}
}
