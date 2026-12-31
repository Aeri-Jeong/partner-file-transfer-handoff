// Package workshop 은 검사실이다. 파일 내용을 실제로 여는 코드는 전부 여기에 있다.
//
// 역할 셋(보안검사, 열람, 잠금 처리)은 같은 패키지지만 서로 다른 파드로 띄우고
// 서로 다른 서명 열쇠를 준다. 외부 통신이 없는 샌드박스에서 돌린다.
package workshop

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"pft/internal/audit"
	"pft/internal/httpx"
	"pft/internal/seal"
)

// Scanner 는 보안모듈 어댑터다. 호출 방식(API, MCP)이 바뀌어도 이 인터페이스만 맞추면 된다.
// err 는 "검사하지 못함"이며 절대 통과로 취급하지 않는다.
type Scanner interface {
	Scan(ctx context.Context, name string, data []byte) (pass bool, reason, engine string, err error)
}

// DRM 은 NASCA 어댑터다.
type DRM interface {
	// Decrypt 는 NASCA 로 암호화된 파일이면 복호화하고, 아니면 그대로 돌려준다.
	Decrypt(ctx context.Context, data []byte) ([]byte, error)
	// Protect 는 수신자·기간 정책을 적용한 반출본을 만든다.
	Protect(ctx context.Context, data []byte, p Policy) ([]byte, error)
}

type Policy struct {
	ExportID   string   `json:"export_id"`
	Recipients []string `json:"recipients"`
	ExpiresAt  int64    `json:"expires_at"`
}

func sha(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

func fetch(ctx context.Context, vaultURL, area, id, grant string) ([]byte, error) {
	resp, err := httpx.Do(ctx, "GET", vaultURL+"/blobs/"+area+"/"+id, map[string]string{"X-Grant": grant}, nil)
	if err != nil {
		return nil, err
	}
	if err := httpx.Check(resp); err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func relay(w http.ResponseWriter, err error) {
	var se *httpx.StatusError
	if errors.As(err, &se) && se.Code >= 400 && se.Code < 500 {
		httpx.Fail(w, se.Code, se.Msg)
		return
	}
	httpx.Fail(w, 502, err.Error())
}

func health(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
}

// ---- 보안검사 ----

type ScanConfig struct {
	Priv     ed25519.PrivateKey
	Keys     seal.Keyring
	VaultURL string
	Scanner  Scanner
	DRM      DRM
	Attempts int           // 검사 시도 횟수(기본 3)
	Timeout  time.Duration // 한 번의 검사 제한 시간(기본 60초)
}

func NewScan(cfg ScanConfig) http.Handler {
	if cfg.Attempts <= 0 {
		cfg.Attempts = 3
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	mux := http.NewServeMux()
	health(mux)
	mux.HandleFunc("POST /scan", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Grant    string `json:"grant"`
			Area     string `json:"area"`
			Purpose  string `json:"purpose"`
			ExportID string `json:"export_id"`
			Name     string `json:"name"`
		}
		if !httpx.ReadJSON(w, r, &q) {
			return
		}
		g, _, err := cfg.Keys.VerifyGrant(q.Grant)
		if err != nil || g.Action != "scan" {
			httpx.Fail(w, 403, "검사 허가서가 올바르지 않음")
			return
		}
		if (q.Purpose == "upload") != (q.Area == "pending") || (q.Purpose != "upload" && q.Purpose != "export") || g.ExportID != q.ExportID {
			httpx.Fail(w, 400, "검사 목적과 대상이 맞지 않음")
			return
		}
		data, err := fetch(r.Context(), cfg.VaultURL, q.Area, g.VersionID, q.Grant)
		if err != nil {
			relay(w, err)
			return
		}
		st := seal.ScanStamp{VersionID: g.VersionID, SHA256: sha(data), Purpose: q.Purpose, ExportID: q.ExportID, Result: "fail", At: time.Now().Unix()}

		// NASCA 파일이면 복호화한 뒤 검사한다. 복호화본은 메모리에만 있다가 사라진다.
		plain, err := cfg.DRM.Decrypt(r.Context(), data)
		if err != nil {
			st.Reason = "복호화 실패로 검사 불가"
		} else {
			var lastErr error
			for i := 0; i < cfg.Attempts; i++ {
				ctx, cancel := context.WithTimeout(r.Context(), cfg.Timeout)
				pass, reason, engine, err := cfg.Scanner.Scan(ctx, q.Name, plain)
				cancel()
				if err != nil {
					lastErr = err
					continue
				}
				lastErr = nil
				st.Engine, st.Reason = engine, reason
				if pass {
					st.Result = "pass"
				}
				break
			}
			// 오류·시간 초과는 통과가 아니다. 정해진 횟수를 넘기면 반려한다.
			if lastErr != nil {
				st.Reason = fmt.Sprintf("검사 불가(%d회 시도): %v", cfg.Attempts, lastErr)
			}
		}
		httpx.JSON(w, 200, map[string]string{"stamp": seal.Sign(cfg.Priv, seal.KScan, st)})
	})
	return mux
}

// ---- 열람 ----

type ViewConfig struct {
	Keys     seal.Keyring
	VaultURL string
	Audit    *audit.Client
}

// NewView 는 파일을 열어 화면으로 보낼 내용을 만든다.
// TODO(연동): 문서 형식의 웹 열람·편집은 ONLYOFFICE 가 이 자리에서 맡는다. 지금은 원문과 워터마크 정보만 돌려준다.
func NewView(cfg ViewConfig) http.Handler {
	mux := http.NewServeMux()
	health(mux)
	mux.HandleFunc("POST /render", func(w http.ResponseWriter, r *http.Request) {
		gt := r.Header.Get("X-Grant")
		g, sess, err := cfg.Keys.VerifyGrant(gt)
		if err != nil {
			httpx.Fail(w, 401, err.Error())
			return
		}
		area := map[string]string{"read": "clean", "download": "clean", "quarantine_read": "quarantine"}[g.Action]
		if area == "" {
			httpx.Fail(w, 403, "열람용 허가서가 아님")
			return
		}
		data, err := fetch(r.Context(), cfg.VaultURL, area, g.VersionID, gt)
		if err != nil {
			relay(w, err)
			return
		}
		mark := fmt.Sprintf("%s | %s | %s", sess.Sub, time.Now().Format("2006-01-02 15:04:05"), sess.IP)
		w.Header().Set("X-Watermark", url.QueryEscape(mark))
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	})
	return mux
}

// ---- 잠금(DRM) 처리 ----

type DRMConfig struct {
	Priv     ed25519.PrivateKey
	Keys     seal.Keyring
	VaultURL string
	DRM      DRM
}

func NewDRM(cfg DRMConfig) http.Handler {
	mux := http.NewServeMux()
	health(mux)
	mux.HandleFunc("POST /protect", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Grant    string `json:"grant"`
			Scan     string `json:"scan"`
			Approval string `json:"approval"`
		}
		if !httpx.ReadJSON(w, r, &q) {
			return
		}
		g, _, err := cfg.Keys.VerifyGrant(q.Grant)
		if err != nil || g.Action != "drm" {
			httpx.Fail(w, 403, "잠금 처리 허가서가 올바르지 않음")
			return
		}
		// 검사와 결재가 끝난 건만 잠금 처리한다. 사무실의 말이 아니라 도장을 직접 본다.
		var ap seal.ApprovalStamp
		var sc seal.ScanStamp
		if seal.Verify(cfg.Keys.Approval, seal.KApproval, q.Approval, &ap) != nil ||
			seal.Verify(cfg.Keys.Scan, seal.KScan, q.Scan, &sc) != nil {
			httpx.Fail(w, 403, "검사 또는 결재 도장이 올바르지 않음")
			return
		}
		if sc.Result != "pass" || sc.Purpose != "export" || sc.ExportID != ap.ExportID || sc.SHA256 != ap.SHA256 ||
			ap.ExportID != g.ExportID || ap.VersionID != g.VersionID || ap.Tenant != g.Tenant || ap.Requester == ap.Approver {
			httpx.Fail(w, 403, "도장과 허가서의 내용이 서로 맞지 않음")
			return
		}
		data, err := fetch(r.Context(), cfg.VaultURL, "clean", g.VersionID, q.Grant)
		if err != nil {
			relay(w, err)
			return
		}
		if sha(data) != ap.SHA256 {
			httpx.Fail(w, 409, "결재된 내용과 현재 파일이 다름")
			return
		}
		plain, err := cfg.DRM.Decrypt(r.Context(), data)
		if err != nil {
			httpx.Fail(w, 502, "복호화 실패")
			return
		}
		out, err := cfg.DRM.Protect(r.Context(), plain, Policy{ExportID: ap.ExportID, Recipients: ap.Recipients, ExpiresAt: ap.ExpiresAt})
		if err != nil {
			httpx.Fail(w, 502, "DRM 적용 실패")
			return
		}
		resp, err := httpx.Do(r.Context(), "PUT", cfg.VaultURL+"/outbox/"+ap.ExportID, map[string]string{"X-Grant": q.Grant}, bytes.NewReader(out))
		if err != nil {
			httpx.Fail(w, 502, err.Error())
			return
		}
		if err := httpx.Check(resp); err != nil {
			relay(w, err)
			return
		}
		resp.Body.Close()
		st := seal.DRMStamp{ExportID: ap.ExportID, VersionID: ap.VersionID, SrcSHA256: ap.SHA256, OutSHA256: sha(out),
			Tenant: ap.Tenant, Recipients: ap.Recipients, At: time.Now().Unix()}
		httpx.JSON(w, 200, map[string]string{"stamp": seal.Sign(cfg.Priv, seal.KDRM, st)})
	})
	return mux
}

// ---- 어댑터 구현 ----

// HTTPScanner 는 보안모듈을 HTTP 로 호출한다. 응답은 {"result":"pass|fail","errormsg":"","model":""}.
// 그 밖의 모든 응답(다른 상태 코드, 다른 값, 형식 오류)은 "검사하지 못함"이다.
type HTTPScanner struct{ URL string }

func (h HTTPScanner) Scan(ctx context.Context, name string, data []byte) (bool, string, string, error) {
	resp, err := httpx.Do(ctx, "POST", h.URL, map[string]string{"Content-Type": "application/octet-stream", "X-File-Name": url.QueryEscape(name)}, bytes.NewReader(data))
	if err != nil {
		return false, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false, "", "", fmt.Errorf("보안모듈 응답 코드 %d", resp.StatusCode)
	}
	var out struct {
		Result   string `json:"result"`
		ErrorMsg string `json:"errormsg"`
		Model    string `json:"model"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return false, "", "", errors.New("보안모듈 응답 형식 오류")
	}
	switch out.Result {
	case "pass":
		return true, "", out.Model, nil
	case "fail":
		return false, out.ErrorMsg, out.Model, nil
	}
	return false, "", "", errors.New("보안모듈 응답 형식 오류")
}

// MockScanner 는 개발·시험용이다. 금칙어가 있으면 반려하고, ErrorOn 이 있으면 오류를 낸다.
type MockScanner struct {
	Deny    []string
	ErrorOn string
}

func (m MockScanner) Scan(_ context.Context, _ string, data []byte) (bool, string, string, error) {
	if m.ErrorOn != "" && bytes.Contains(data, []byte(m.ErrorOn)) {
		return false, "", "", errors.New("보안모듈 응답 없음")
	}
	for _, d := range m.Deny {
		if bytes.Contains(data, []byte(d)) {
			return false, "금칙어 포함: " + d, "mock-1", nil
		}
	}
	return true, "", "mock-1", nil
}

// MockNASCA 는 개발·시험용이다. 실제 보호 기능이 없으며 흐름 확인에만 쓴다.
type MockNASCA struct{}

var nascaMagic = []byte("NASCA-MOCK\n")

func (MockNASCA) Decrypt(_ context.Context, data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, nascaMagic) {
		return data, nil
	}
	rest := data[len(nascaMagic):]
	i := bytes.IndexByte(rest, '\n')
	if i < 0 {
		return nil, errors.New("NASCA 형식 오류")
	}
	return rest[i+1:], nil
}

func (MockNASCA) Protect(_ context.Context, data []byte, p Policy) ([]byte, error) {
	pj, _ := json.Marshal(p)
	return append(append(append([]byte{}, nascaMagic...), append(pj, '\n')...), data...), nil
}
