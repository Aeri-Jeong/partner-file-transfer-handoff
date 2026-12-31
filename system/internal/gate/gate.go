// Package gate 는 반출구다. 파일이 건물 밖으로 나가는 유일한 문.
//
// 반출구는 사무실에서 다운로드 횟수·회수 여부를 확인받지만, 그 답을 믿고 문을 열지는
// 않는다. 도장 세 개(검사·결재·잠금)를 직접 검증하고, 금고도 같은 검증을 한 번 더 한다.
package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"

	"pft/internal/audit"
	"pft/internal/httpx"
	"pft/internal/seal"
)

const SessionCookie = "pft_session"

type Config struct {
	CoreInternalURL string
	VaultURL        string
	Keys            seal.Keyring
	Audit           *audit.Client
	TrustProxy      bool
}

func New(cfg Config) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("GET /exports/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if c, err := r.Cookie(SessionCookie); err == nil {
			tok = c.Value
		}
		var s seal.Session
		if err := seal.Verify(cfg.Keys.IDP, seal.KSession, tok, &s); err != nil {
			httpx.Fail(w, 401, "로그인이 필요함")
			return
		}
		deny := func(code int, why string) {
			_ = cfg.Audit.Log(r.Context(), audit.By(s, "반출 다운로드", id, "차단", why))
			httpx.Fail(w, code, why)
		}
		if s.IP != httpx.ClientIP(r, cfg.TrustProxy) {
			deny(401, "로그인한 위치와 다른 곳에서의 요청")
			return
		}
		// 1) 사무실: 회수·만료·횟수 확인과 차감
		var b seal.Bundle
		if err := httpx.PostJSON(r.Context(), cfg.CoreInternalURL+"/internal/exports/"+id+"/consume", nil,
			map[string]string{"session": tok}, &b); err != nil {
			var se *httpx.StatusError
			if errors.As(err, &se) && se.Code < 500 {
				deny(se.Code, se.Msg)
			} else {
				deny(502, "반출 상태를 확인할 수 없음")
			}
			return
		}
		// 2) 반출구: 도장 세 개를 직접 검증
		v, err := cfg.Keys.VerifyBundle(tok, b)
		if err != nil || v.Approval.ExportID != id {
			deny(403, "반출 도장 검증 실패")
			return
		}
		// 3) 금고: 같은 도장을 다시 검증한 뒤 반출본을 내준다
		resp, err := httpx.Do(r.Context(), "GET", cfg.VaultURL+"/outbox/"+id, map[string]string{
			"X-Session": tok, "X-Scan-Stamp": b.Scan, "X-Approval-Stamp": b.Approval, "X-DRM-Stamp": b.DRM}, nil)
		if err != nil {
			deny(502, "금고에 연결할 수 없음")
			return
		}
		if err := httpx.Check(resp); err != nil {
			deny(403, "금고가 반출을 거부")
			return
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			deny(502, "반출본을 읽지 못함")
			return
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != v.DRM.OutSHA256 {
			deny(403, "잠금 처리된 반출본이 아님")
			return
		}
		// 기록을 남기지 못하면 내보내지 않는다.
		if err := cfg.Audit.Log(r.Context(), audit.By(s, "반출 다운로드", id, "성공", "sha256="+v.DRM.OutSHA256)); err != nil {
			httpx.Fail(w, 503, "이력을 남길 수 없어 중단")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="export-`+id+`.nasca"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	})
	return mux
}
