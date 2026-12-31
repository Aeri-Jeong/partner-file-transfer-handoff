// Package approval 은 결재 시스템의 대역이다. 운영에서는 사내 결재 시스템이 이 역할을 한다.
//
// 핵심은 결재 도장을 사무실이 아닌 별도의 열쇠로 찍는다는 점이다. 결재자의 세션을
// 직접 확인하므로, 사무실이 뚫려도 승인된 것처럼 꾸밀 수 없다.
package approval

import (
	"crypto/ed25519"
	"net/http"
	"time"

	"pft/internal/audit"
	"pft/internal/httpx"
	"pft/internal/seal"
)

type Config struct {
	Priv  ed25519.PrivateKey
	Keys  seal.Keyring
	Audit *audit.Client
}

func New(cfg Config) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("POST /decide", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Session string `json:"session"`
			Request string `json:"request"`
			Approve bool   `json:"approve"`
			Comment string `json:"comment"`
		}
		if !httpx.ReadJSON(w, r, &q) {
			return
		}
		var s seal.Session
		var req seal.ExportReq
		if err := seal.Verify(cfg.Keys.IDP, seal.KSession, q.Session, &s); err != nil {
			httpx.Fail(w, 401, "결재자 세션이 올바르지 않음")
			return
		}
		if err := seal.Verify(cfg.Keys.Core, seal.KExportReq, q.Request, &req); err != nil {
			httpx.Fail(w, 400, "결재 요청이 올바르지 않음")
			return
		}
		deny := func(why string) {
			_ = cfg.Audit.Log(r.Context(), audit.By(s, "결재", req.ExportID, "차단", why))
			httpx.Fail(w, 403, why)
		}
		switch {
		case s.UType != "employee" || s.Zone != "internal":
			deny("결재는 사내망의 임직원만 할 수 있음")
			return
		case s.Sub != req.Approver:
			deny("이 건의 결재자로 지정되지 않음")
			return
		case s.Sub == req.Requester:
			deny("본인이 신청한 건은 본인이 결재할 수 없음")
			return
		}
		out := map[string]any{"approved": q.Approve}
		result := "반려"
		if q.Approve {
			result = "승인"
			out["stamp"] = seal.Sign(cfg.Priv, seal.KApproval, seal.ApprovalStamp{
				ExportID: req.ExportID, VersionID: req.VersionID, SHA256: req.SHA256, Tenant: req.Tenant,
				Requester: req.Requester, Approver: s.Sub, Recipients: req.Recipients,
				ExpiresAt: req.ExpiresAt, MaxDownloads: req.MaxDownloads, At: time.Now().Unix(),
			})
		}
		if err := cfg.Audit.Log(r.Context(), audit.By(s, "결재", req.ExportID, "성공", result+": "+q.Comment)); err != nil {
			httpx.Fail(w, 503, "이력을 남길 수 없어 중단")
			return
		}
		httpx.JSON(w, 200, out)
	})
	return mux
}
