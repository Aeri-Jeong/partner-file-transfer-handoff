// Package vault 는 금고다. 파일을 암호화해 네 칸에 나눠 보관한다.
//
//	pending    검사 대기. 검사실만 읽을 수 있다.
//	clean      정상. 검사 통과 도장이 있어야만 들어온다.
//	quarantine 격리. 보안감사만 읽을 수 있다.
//	outbox     잠금(DRM) 처리된 반출본. 도장 세 개가 있어야만 나간다.
//
// 금고는 사무실을 믿지 않는다. 칸을 옮길 때는 검사실의 도장을, 반출본을 내줄 때는
// 도장 세 개를 직접 검증하고, 열쇠는 매번 열쇠 보관소에 요청한다.
package vault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"

	"pft/internal/audit"
	"pft/internal/httpx"
	"pft/internal/seal"
)

type Config struct {
	Dir     string
	KMSURL  string
	Keys    seal.Keyring
	Audit   *audit.Client
	MaxSize int64
}

type meta struct {
	ID      string `json:"id"`
	Tenant  string `json:"tenant"`
	SHA256  string `json:"sha256"`
	Size    int    `json:"size"`
	Wrapped string `json:"wrapped"`
}

type server struct {
	cfg Config
	mu  sync.Mutex
}

var (
	areas   = []string{"pending", "clean", "quarantine", "outbox"}
	idRegex = regexp.MustCompile(`^[a-z0-9]{4,64}$`)
)

func New(cfg Config) (http.Handler, error) {
	if cfg.MaxSize == 0 {
		cfg.MaxSize = 64 << 20
	}
	for _, a := range areas {
		if err := os.MkdirAll(filepath.Join(cfg.Dir, a), 0o700); err != nil {
			return nil, err
		}
	}
	s := &server{cfg: cfg}
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /blobs/pending/{id}", s.putPending)
	mux.HandleFunc("GET /blobs/{area}/{id}", s.get)
	mux.HandleFunc("POST /move", s.move)
	mux.HandleFunc("POST /discard", s.discard)
	mux.HandleFunc("PUT /outbox/{id}", s.putOutbox)
	mux.HandleFunc("GET /outbox/{id}", s.getOutbox)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	return mux, nil
}

func (s *server) path(area, id, ext string) string {
	return filepath.Join(s.cfg.Dir, area, id+ext)
}

func (s *server) find(id string, in ...string) (string, meta, bool) {
	for _, a := range in {
		b, err := os.ReadFile(s.path(a, id, ".json"))
		if err != nil {
			continue
		}
		var m meta
		if json.Unmarshal(b, &m) == nil {
			return a, m, true
		}
	}
	return "", meta{}, false
}

func aead(dekB64 string) (cipher.AEAD, error) {
	dek, err := base64.StdEncoding.DecodeString(dekB64)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func aad(m meta) []byte { return []byte(m.Tenant + "|" + m.ID + "|" + m.SHA256) }

// write 는 열쇠 보관소에서 새 열쇠를 받아 암호화해 저장한다.
func (s *server) write(ctx context.Context, area, id, grant string, g seal.Grant, data []byte) (meta, error) {
	sum := sha256.Sum256(data)
	m := meta{ID: id, Tenant: g.Tenant, SHA256: hex.EncodeToString(sum[:]), Size: len(data)}
	var k struct{ DEK, Wrapped string }
	if err := httpx.PostJSON(ctx, s.cfg.KMSURL+"/datakey", nil, map[string]string{"grant": grant, "id": id}, &k); err != nil {
		return m, err
	}
	a, err := aead(k.DEK)
	if err != nil {
		return m, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return m, err
	}
	m.Wrapped = k.Wrapped
	mj, _ := json.Marshal(m)
	if err := os.WriteFile(s.path(area, id, ".bin"), a.Seal(nonce, nonce, data, aad(m)), 0o600); err != nil {
		return m, err
	}
	return m, os.WriteFile(s.path(area, id, ".json"), mj, 0o600)
}

func (s *server) decrypt(area string, m meta, dekB64 string) ([]byte, error) {
	a, err := aead(dekB64)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(s.path(area, m.ID, ".bin"))
	if err != nil || len(raw) < a.NonceSize() {
		return nil, errors.New("저장된 파일을 읽을 수 없음")
	}
	data, err := a.Open(nil, raw[:a.NonceSize()], raw[a.NonceSize():], aad(m))
	if err != nil {
		return nil, errors.New("복호화 실패(저장된 파일이 변조됨)")
	}
	return data, nil
}

func (s *server) relocate(id, from, to string) error {
	if err := os.Rename(s.path(from, id, ".bin"), s.path(to, id, ".bin")); err != nil {
		return err
	}
	return os.Rename(s.path(from, id, ".json"), s.path(to, id, ".json"))
}

func (s *server) body(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxSize))
	if err != nil {
		httpx.Fail(w, 413, "파일이 너무 큼")
		return nil, false
	}
	return data, true
}

func statusOf(err error) int {
	var se *httpx.StatusError
	if errors.As(err, &se) && se.Code >= 400 && se.Code < 500 {
		return se.Code
	}
	return 502
}

func (s *server) putPending(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	gt := r.Header.Get("X-Grant")
	g, sess, err := s.cfg.Keys.VerifyGrant(gt)
	if err != nil || g.Action != "store" || g.VersionID != id || !idRegex.MatchString(id) {
		httpx.Fail(w, 403, "저장 허가서가 올바르지 않음")
		return
	}
	data, ok := s.body(w, r)
	if !ok {
		return
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != g.SHA256 {
		httpx.Fail(w, 400, "허가서의 내용 해시와 실제 파일이 다름")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, _, exists := s.find(id, areas...); exists {
		httpx.Fail(w, 409, "이미 존재하는 버전(덮어쓰기 불가)")
		return
	}
	if _, err := s.write(r.Context(), "pending", id, gt, g, data); err != nil {
		httpx.Fail(w, statusOf(err), "저장 실패: "+err.Error())
		return
	}
	_ = s.cfg.Audit.Log(r.Context(), audit.By(sess, "금고 입고", id, "성공", "검사 대기"))
	w.WriteHeader(201)
}

// get 은 파일 내용을 평문으로 내준다. 받는 쪽은 검사실뿐이어야 하며(네트워크 정책),
// 허가서의 행위와 칸이 맞아야 한다.
func (s *server) get(w http.ResponseWriter, r *http.Request) {
	area, id := r.PathValue("area"), r.PathValue("id")
	gt := r.Header.Get("X-Grant")
	g, sess, err := s.cfg.Keys.VerifyGrant(gt)
	if err != nil {
		httpx.Fail(w, 401, err.Error())
		return
	}
	allowed := map[string][]string{
		"scan":            {"pending", "clean"},
		"read":            {"clean"},
		"download":        {"clean"},
		"drm":             {"clean"},
		"quarantine_read": {"quarantine"},
	}
	if g.VersionID != id || !slices.Contains(allowed[g.Action], area) {
		_ = s.cfg.Audit.Log(r.Context(), audit.By(sess, "금고 출고", id, "차단", "허가서와 요청이 맞지 않음: "+g.Action+"/"+area))
		httpx.Fail(w, 403, "허가서와 요청이 맞지 않음")
		return
	}
	if g.Action == "quarantine_read" && !sess.Has("auditor") {
		httpx.Fail(w, 403, "격리 파일은 보안감사만 열 수 있음")
		return
	}
	_, m, ok := s.find(id, area)
	if !ok {
		httpx.Fail(w, 404, "해당 칸에 파일이 없음")
		return
	}
	if m.Tenant != g.Tenant {
		httpx.Fail(w, 403, "허가서의 협력사 구분이 파일과 다름")
		return
	}
	var k struct{ DEK string }
	if err := httpx.PostJSON(r.Context(), s.cfg.KMSURL+"/unwrap", nil,
		map[string]string{"grant": gt, "id": id, "wrapped": m.Wrapped}, &k); err != nil {
		httpx.Fail(w, statusOf(err), "열쇠 보관소가 거부: "+err.Error())
		return
	}
	data, err := s.decrypt(area, m, k.DEK)
	if err != nil {
		httpx.Fail(w, 500, err.Error())
		return
	}
	// 기록을 남기지 못하면 내주지 않는다.
	if err := s.cfg.Audit.Log(r.Context(), audit.By(sess, "금고 출고", id, "성공", g.Action+"/"+area)); err != nil {
		httpx.Fail(w, 503, "이력을 남길 수 없어 중단")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-SHA256", m.SHA256)
	_, _ = w.Write(data)
}

// move 는 검사 대기 칸의 파일을 검사실 도장에 따라 정상 또는 격리 칸으로 옮긴다.
// 통과 도장 없이 정상 칸에 들어가는 길은 없다.
func (s *server) move(w http.ResponseWriter, r *http.Request) {
	var q struct {
		VersionID string `json:"version_id"`
		Stamp     string `json:"stamp"`
	}
	if !httpx.ReadJSON(w, r, &q) {
		return
	}
	var st seal.ScanStamp
	if err := seal.Verify(s.cfg.Keys.Scan, seal.KScan, q.Stamp, &st); err != nil {
		httpx.Fail(w, 403, "검사 도장이 올바르지 않음")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, m, ok := s.find(q.VersionID, "pending")
	if !ok {
		httpx.Fail(w, 404, "검사 대기 칸에 파일이 없음")
		return
	}
	if st.VersionID != m.ID || st.SHA256 != m.SHA256 || st.Purpose != "upload" {
		httpx.Fail(w, 403, "도장이 이 파일의 것이 아님")
		return
	}
	to := "quarantine"
	if st.Result == "pass" {
		to = "clean"
	}
	if err := s.relocate(m.ID, "pending", to); err != nil {
		httpx.Fail(w, 500, "이동 실패")
		return
	}
	_ = s.cfg.Audit.Log(r.Context(), audit.Event{Actor: "system", Action: "금고 칸 이동", Target: m.ID, Result: "성공", Detail: "pending→" + to})
	httpx.JSON(w, 200, map[string]string{"area": to})
}

// discard 는 파일을 격리 칸으로 옮긴다(사용자 삭제). 격리 방향으로만 움직인다.
func (s *server) discard(w http.ResponseWriter, r *http.Request) {
	g, sess, err := s.cfg.Keys.VerifyGrant(r.Header.Get("X-Grant"))
	if err != nil || g.Action != "delete" {
		httpx.Fail(w, 403, "삭제 허가서가 올바르지 않음")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	from, m, ok := s.find(g.VersionID, "clean", "pending")
	if !ok {
		httpx.Fail(w, 404, "파일이 없음")
		return
	}
	if m.Tenant != g.Tenant {
		httpx.Fail(w, 403, "허가서의 협력사 구분이 파일과 다름")
		return
	}
	if err := s.relocate(m.ID, from, "quarantine"); err != nil {
		httpx.Fail(w, 500, "이동 실패")
		return
	}
	_ = s.cfg.Audit.Log(r.Context(), audit.By(sess, "금고 칸 이동", m.ID, "성공", from+"→quarantine"))
	w.WriteHeader(204)
}

func (s *server) putOutbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	gt := r.Header.Get("X-Grant")
	g, sess, err := s.cfg.Keys.VerifyGrant(gt)
	if err != nil || g.Action != "drm" || g.ExportID != id || !idRegex.MatchString(id) {
		httpx.Fail(w, 403, "잠금 처리 허가서가 올바르지 않음")
		return
	}
	data, ok := s.body(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, _, exists := s.find(id, "outbox"); exists {
		httpx.Fail(w, 409, "이미 만들어진 반출본")
		return
	}
	m, err := s.write(r.Context(), "outbox", id, gt, g, data)
	if err != nil {
		httpx.Fail(w, statusOf(err), "저장 실패: "+err.Error())
		return
	}
	_ = s.cfg.Audit.Log(r.Context(), audit.By(sess, "반출본 입고", id, "성공", ""))
	httpx.JSON(w, 201, map[string]string{"sha256": m.SHA256})
}

// getOutbox 는 반출본을 내준다. 세 번째 자물쇠: 도장 세 개를 금고가 직접 확인한다.
func (s *server) getOutbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sessTok := r.Header.Get("X-Session")
	b := seal.Bundle{Scan: r.Header.Get("X-Scan-Stamp"), Approval: r.Header.Get("X-Approval-Stamp"), DRM: r.Header.Get("X-DRM-Stamp")}
	v, err := s.cfg.Keys.VerifyBundle(sessTok, b)
	if err != nil || v.Approval.ExportID != id {
		why := "반출 건 번호가 다름"
		if err != nil {
			why = err.Error()
		}
		_ = s.cfg.Audit.Log(r.Context(), audit.By(v.Session, "반출본 출고", id, "차단", why))
		httpx.Fail(w, 403, "반출 도장 검증 실패: "+why)
		return
	}
	_, m, ok := s.find(id, "outbox")
	if !ok {
		httpx.Fail(w, 404, "반출본이 없음")
		return
	}
	if m.SHA256 != v.DRM.OutSHA256 || m.Tenant != v.Approval.Tenant {
		httpx.Fail(w, 403, "잠금 도장이 이 반출본의 것이 아님")
		return
	}
	var k struct{ DEK string }
	if err := httpx.PostJSON(r.Context(), s.cfg.KMSURL+"/unwrap-export", nil,
		map[string]any{"session": sessTok, "bundle": b, "wrapped": m.Wrapped}, &k); err != nil {
		httpx.Fail(w, statusOf(err), "열쇠 보관소가 거부: "+err.Error())
		return
	}
	data, err := s.decrypt("outbox", m, k.DEK)
	if err != nil {
		httpx.Fail(w, 500, err.Error())
		return
	}
	if err := s.cfg.Audit.Log(r.Context(), audit.By(v.Session, "반출본 출고", id, "성공", "")); err != nil {
		httpx.Fail(w, 503, "이력을 남길 수 없어 중단")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = io.Copy(w, bytes.NewReader(data))
}
