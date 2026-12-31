package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"pft/internal/httpx"
	"pft/internal/seal"
)

type exportRow struct {
	ID, FileID, VersionID, SHA256, Tenant, Requester, Approver, Reason, Status, Comment string
	Recipients                                                                          []string
	ExpiresAt, Created                                                                  int64
	MaxDownloads                                                                        int
	Scan, Approval, DRM                                                                 string
}

func (c *Core) export(id string) (exportRow, error) {
	var e exportRow
	var rec string
	err := c.db.QueryRow(`SELECT id, file_id, version_id, sha256, tenant, requester, approver, recipients, reason, expires_at, max_downloads,
		status, scan_stamp, approval_stamp, drm_stamp, comment, created_at FROM exports WHERE id=?`, id).
		Scan(&e.ID, &e.FileID, &e.VersionID, &e.SHA256, &e.Tenant, &e.Requester, &e.Approver, &rec, &e.Reason, &e.ExpiresAt, &e.MaxDownloads,
			&e.Status, &e.Scan, &e.Approval, &e.DRM, &e.Comment, &e.Created)
	if errors.Is(err, sql.ErrNoRows) {
		return e, errNotFound
	}
	_ = json.Unmarshal([]byte(rec), &e.Recipients)
	return e, err
}

func (e exportRow) view() map[string]any {
	return map[string]any{"id": e.ID, "file_id": e.FileID, "version_id": e.VersionID, "requester": e.Requester, "approver": e.Approver,
		"recipients": e.Recipients, "reason": e.Reason, "expires_at": e.ExpiresAt, "max_downloads": e.MaxDownloads, "status": e.Status, "comment": e.Comment}
}

func (c *Core) setExport(id, status, comment string) {
	_, _ = c.db.Exec(`UPDATE exports SET status=?, comment=? WHERE id=?`, status, comment, id)
}

// createExport 는 반출을 신청한다. 신청 시점의 버전을 고정하고 반출용 검사를 다시 돌린다.
func (c *Core) createExport(w http.ResponseWriter, r *http.Request, a actor) {
	var q struct {
		FileID       string   `json:"file_id"`
		Recipients   []string `json:"recipients"`
		Reason       string   `json:"reason"`
		ExpiresAt    string   `json:"expires_at"`
		MaxDownloads int      `json:"max_downloads"`
		Approver     string   `json:"approver"`
	}
	if !httpx.ReadJSON(w, r, &q) {
		return
	}
	f, err := c.file(q.FileID)
	if err != nil || !a.employee() || !c.can(a, f, "export") {
		c.deny(w, r, a, "반출 신청", q.FileID, "반출을 신청할 권한이 없음")
		return
	}
	exp, err := time.Parse(time.RFC3339, q.ExpiresAt)
	bad := func(msg string) { httpx.Fail(w, 400, msg) }
	switch {
	case strings.TrimSpace(q.Reason) == "":
		bad("반출 사유는 필수입니다")
		return
	case len(q.Recipients) == 0:
		bad("수신자는 필수입니다")
		return
	case err != nil || !exp.After(time.Now()) || exp.After(time.Now().AddDate(0, 0, c.cfg.MaxExportDays)):
		bad(fmt.Sprintf("유효기간은 필수이며 최대 %d일입니다", c.cfg.MaxExportDays))
		return
	case q.MaxDownloads < 1 || q.MaxDownloads > c.cfg.MaxDownloads:
		bad(fmt.Sprintf("다운로드 횟수는 1~%d회입니다", c.cfg.MaxDownloads))
		return
	case q.Approver == a.s.Sub:
		bad("본인이 신청한 건은 본인이 결재할 수 없습니다")
		return
	}
	if u, ok := c.cfg.Dir.Usable(q.Approver, time.Now()); !ok || u.Type != "employee" {
		bad("결재자는 재직 중인 임직원이어야 합니다")
		return
	}
	slices.Sort(q.Recipients)
	q.Recipients = slices.Compact(q.Recipients)
	for _, id := range q.Recipients {
		// 수신자는 이 공간의 대상 협력사 직원이어야 한다.
		if u, ok := c.cfg.Dir.Usable(id, time.Now()); !ok || u.Type != "partner" || u.Partner != f.Tenant {
			bad("수신자 " + id + " 는 이 공간의 대상 협력사 소속이 아닙니다")
			return
		}
	}
	v, err := c.version(f.Current)
	if err != nil {
		httpx.Fail(w, 500, "현재 버전을 찾을 수 없음")
		return
	}
	rec, _ := json.Marshal(q.Recipients)
	e := exportRow{ID: seal.NewID("ex"), FileID: f.ID, VersionID: v.ID, SHA256: v.SHA256, Tenant: f.Tenant}
	if _, err := c.db.Exec(`INSERT INTO exports(id, file_id, version_id, sha256, tenant, requester, approver, recipients, reason, expires_at, max_downloads, status, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, e.ID, f.ID, v.ID, v.SHA256, f.Tenant, a.s.Sub, q.Approver, string(rec), q.Reason, exp.Unix(), q.MaxDownloads, "SCANNING", time.Now().Unix()); err != nil {
		httpx.Fail(w, 500, "저장 실패")
		return
	}
	_ = c.log(r.Context(), a, "반출 신청", e.ID, "성공", fmt.Sprintf("file=%s version=%s 수신=%s 결재=%s", f.ID, v.ID, strings.Join(q.Recipients, ","), q.Approver))
	go c.scanExport(a, f, e)
	httpx.JSON(w, 201, map[string]string{"id": e.ID, "status": "SCANNING"})
}

func (c *Core) scanExport(a actor, f fileRow, e exportRow) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	st, stamp, err := c.callScan(ctx, a, f, e.VersionID, e.SHA256, "clean", "export", e.ID)
	switch {
	case err != nil:
		c.setExport(e.ID, "HOLD", "검사 보류: "+err.Error())
		_ = c.log(ctx, a, "반출 검사", e.ID, "실패", "검사 보류: "+err.Error())
	case st.Result == "pass":
		_, _ = c.db.Exec(`UPDATE exports SET status='PENDING_APPROVAL', scan_stamp=? WHERE id=? AND status='SCANNING'`, stamp, e.ID)
		_ = c.log(ctx, a, "반출 검사", e.ID, "성공", "pass")
	default:
		// 반출이 반려돼도 사내 파일은 정상 상태로 남는다.
		_, _ = c.db.Exec(`UPDATE exports SET status='REJECTED', comment=? WHERE id=? AND status='SCANNING'`, "보안검사 반려: "+st.Reason, e.ID)
		_ = c.log(ctx, a, "반출 검사", e.ID, "성공", "fail: "+st.Reason)
	}
}

// decide 는 결재를 결재 시스템에 넘기고, 승인되면 잠금(DRM) 처리까지 진행한다.
func (c *Core) decide(w http.ResponseWriter, r *http.Request, a actor) {
	var q struct {
		Approve bool   `json:"approve"`
		Comment string `json:"comment"`
	}
	if !httpx.ReadJSON(w, r, &q) {
		return
	}
	e, err := c.export(r.PathValue("id"))
	if err != nil || !a.employee() || e.Approver != a.s.Sub {
		c.deny(w, r, a, "결재", r.PathValue("id"), "이 건의 결재자가 아님")
		return
	}
	if e.Status != "PENDING_APPROVAL" && e.Status != "DRM_FAILED" {
		httpx.Fail(w, 409, "결재할 수 있는 상태가 아닙니다: "+e.Status)
		return
	}
	if e.Status == "PENDING_APPROVAL" {
		req := seal.Sign(c.cfg.Priv, seal.KExportReq, seal.ExportReq{ExportID: e.ID, VersionID: e.VersionID, SHA256: e.SHA256, Tenant: e.Tenant,
			Requester: e.Requester, Approver: e.Approver, Recipients: e.Recipients, ExpiresAt: e.ExpiresAt, MaxDownloads: e.MaxDownloads,
			Exp: time.Now().Add(2 * time.Minute).Unix()})
		var out struct {
			Approved bool
			Stamp    string
		}
		if err := httpx.PostJSON(r.Context(), c.cfg.ApprovalURL+"/decide", nil,
			map[string]any{"session": a.tok, "request": req, "approve": q.Approve, "comment": q.Comment}, &out); err != nil {
			var se *httpx.StatusError
			if errors.As(err, &se) && se.Code == 403 {
				httpx.Fail(w, 403, se.Msg)
			} else {
				httpx.Fail(w, 502, "결재 시스템에 연결할 수 없음")
			}
			return
		}
		if !out.Approved {
			c.setExport(e.ID, "REJECTED", "결재 반려: "+q.Comment)
			httpx.JSON(w, 200, map[string]string{"status": "REJECTED", "hint": "반출 대신 RBS 내부 공유로 전환할 수 있습니다"})
			return
		}
		e.Approval = out.Stamp
		_, _ = c.db.Exec(`UPDATE exports SET status='DRM', approval_stamp=?, comment=? WHERE id=?`, out.Stamp, q.Comment, e.ID)
	} else if !q.Approve {
		httpx.Fail(w, 409, "이미 승인된 건입니다. 회수는 신청자가 합니다")
		return
	}
	f, err := c.file(e.FileID)
	if err != nil || f.Status != "ACTIVE" {
		c.setExport(e.ID, "REVOKED", "원본 파일이 정상 상태가 아님")
		httpx.Fail(w, 409, "원본 파일이 정상 상태가 아닙니다")
		return
	}
	var out struct{ Stamp string }
	var st seal.DRMStamp
	err = httpx.PostJSON(r.Context(), c.cfg.DRMURL+"/protect", nil,
		map[string]string{"grant": c.grant(a, "drm", f, e.VersionID, e.SHA256, e.ID), "scan": e.Scan, "approval": e.Approval}, &out)
	if err == nil {
		err = seal.Verify(c.cfg.Keys.DRM, seal.KDRM, out.Stamp, &st)
	}
	if err != nil {
		c.setExport(e.ID, "DRM_FAILED", "DRM 적용 실패: "+err.Error())
		_ = c.log(r.Context(), a, "DRM 적용", e.ID, "실패", err.Error())
		httpx.Fail(w, 502, "DRM 적용에 실패했습니다. 다시 시도해 주세요")
		return
	}
	_, _ = c.db.Exec(`UPDATE exports SET status='RELEASED', drm_stamp=? WHERE id=?`, out.Stamp, e.ID)
	_ = c.log(r.Context(), a, "DRM 적용", e.ID, "성공", "반출본 sha256="+st.OutSHA256)
	httpx.JSON(w, 200, map[string]string{"status": "RELEASED"})
}

func (c *Core) revokeExport(w http.ResponseWriter, r *http.Request, a actor) {
	e, err := c.export(r.PathValue("id"))
	if err != nil || !a.employee() || e.Requester != a.s.Sub {
		c.deny(w, r, a, "반출 회수", r.PathValue("id"), "신청자만 회수할 수 있음")
		return
	}
	if slices.Contains([]string{"REJECTED", "EXPIRED", "REVOKED"}, e.Status) {
		httpx.Fail(w, 409, "이미 종료된 반출 건입니다")
		return
	}
	c.setExport(e.ID, "REVOKED", "신청자 회수")
	_ = c.log(r.Context(), a, "반출 회수", e.ID, "성공", "")
	w.WriteHeader(204)
}

func (c *Core) listExports(w http.ResponseWriter, r *http.Request, a actor) {
	box := r.URL.Query().Get("box")
	if a.s.UType == "partner" {
		box = "received"
	}
	where, arg := `requester=?`, a.s.Sub
	switch box {
	case "approve":
		where = `approver=?`
	case "received":
		where, arg = `status='RELEASED' AND tenant=?`, a.s.Tenant
	}
	rows, err := c.db.Query(`SELECT id FROM exports WHERE `+where+` ORDER BY created_at DESC`, arg)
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
		e, err := c.export(id)
		if err != nil || (box == "received" && (!slices.Contains(e.Recipients, a.s.Sub) || time.Now().Unix() > e.ExpiresAt)) {
			continue
		}
		out = append(out, e.view())
	}
	httpx.JSON(w, 200, out)
}

// consume 은 반출구의 요청으로 회수·만료·횟수를 확인하고 한 번을 차감한 뒤 도장 묶음을 내준다.
func (c *Core) consume(w http.ResponseWriter, r *http.Request) {
	var q struct{ Session string }
	if !httpx.ReadJSON(w, r, &q) {
		return
	}
	var s seal.Session
	if err := seal.Verify(c.cfg.Keys.IDP, seal.KSession, q.Session, &s); err != nil {
		httpx.Fail(w, 401, "로그인이 필요합니다")
		return
	}
	a := actor{s, q.Session}
	e, err := c.export(r.PathValue("id"))
	_, usable := c.cfg.Dir.Usable(s.Sub, time.Now())
	switch {
	case err != nil || !usable || !slices.Contains(e.Recipients, s.Sub) || s.Tenant != e.Tenant:
		c.deny(w, r, a, "반출 다운로드", r.PathValue("id"), "반출 건이 없거나 수신자가 아님")
		return
	case e.Status != "RELEASED":
		c.deny(w, r, a, "반출 다운로드", e.ID, "받을 수 없는 상태: "+e.Status)
		return
	case time.Now().Unix() > e.ExpiresAt:
		c.setExport(e.ID, "EXPIRED", "유효기간 만료")
		c.deny(w, r, a, "반출 다운로드", e.ID, "유효기간이 지났음")
		return
	}
	res, err := c.db.Exec(`INSERT INTO export_downloads VALUES(?,?,1) ON CONFLICT(export_id, user_id) DO UPDATE SET count=count+1 WHERE count<?`,
		e.ID, s.Sub, e.MaxDownloads)
	if err != nil {
		httpx.Fail(w, 500, "횟수 기록 실패")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		c.deny(w, r, a, "반출 다운로드", e.ID, "다운로드 횟수를 모두 사용했음")
		return
	}
	httpx.JSON(w, 200, seal.Bundle{Scan: e.Scan, Approval: e.Approval, DRM: e.DRM})
}
