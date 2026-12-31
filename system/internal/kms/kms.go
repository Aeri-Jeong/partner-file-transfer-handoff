// Package kms 는 열쇠 보관소다. 협력사마다 다른 열쇠(KEK)로 파일 열쇠(DEK)를 감싼다.
//
// 이 구현은 개발·검증용 대역이다. 운영에서는 클러스터 밖 HSM/KMS 가 같은 규칙을
// 수행해야 한다. 규칙의 핵심은 두 번째 자물쇠다:
//
//	열쇠를 풀어 달라는 요청이 오면, 사무실의 허가서만 믿지 않고
//	IdP 가 서명한 세션을 직접 확인해 "협력사 사용자는 자기 회사 열쇠만" 받게 한다.
//
// 따라서 사무실의 권한 코드에 버그가 있어 B사 사용자에게 A사 파일 허가서가
// 나가더라도, 열쇠는 나오지 않는다.
package kms

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"

	"pft/internal/audit"
	"pft/internal/httpx"
	"pft/internal/seal"
)

type Config struct {
	Master []byte // 32바이트. 운영에서는 HSM 안에만 존재
	Keys   seal.Keyring
	Audit  *audit.Client
}

type server struct{ cfg Config }

func New(cfg Config) (http.Handler, error) {
	if len(cfg.Master) != 32 {
		return nil, errors.New("KMS 마스터 키는 32바이트")
	}
	s := &server{cfg}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /datakey", s.dataKey)
	mux.HandleFunc("POST /unwrap", s.unwrap)
	mux.HandleFunc("POST /unwrap-export", s.unwrapExport)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	return mux, nil
}

// kek 는 협력사별 열쇠다. 협력사 ID 가 다르면 전혀 다른 열쇠가 나온다.
func (s *server) kek(tenant string) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, s.cfg.Master, nil, "pft-kek/"+tenant, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (s *server) wrap(tenant, id string, dek []byte) (string, error) {
	a, err := s.kek(tenant)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(a.Seal(nonce, nonce, dek, []byte(tenant+"|"+id))), nil
}

func (s *server) open(tenant, id, wrapped string) ([]byte, error) {
	a, err := s.kek(tenant)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil || len(raw) < a.NonceSize() {
		return nil, errors.New("감싼 열쇠 형식 오류")
	}
	return a.Open(nil, raw[:a.NonceSize()], raw[a.NonceSize():], []byte(tenant+"|"+id))
}

// authorize 는 두 번째 자물쇠의 규칙이다.
func authorize(g seal.Grant, sess seal.Session) error {
	if g.Tenant == "" {
		return errors.New("허가서에 협력사 구분이 없음")
	}
	switch sess.UType {
	case "partner":
		if sess.Tenant != g.Tenant {
			return errors.New("다른 협력사의 열쇠는 내줄 수 없음")
		}
		if sess.Zone != "rbs" {
			return errors.New("협력사는 지정 장소에서만 파일을 열 수 있음")
		}
		if !slices.Contains([]string{"store", "scan", "read", "download"}, g.Action) {
			return errors.New("협력사에게 허용되지 않는 행위")
		}
	case "employee":
		if sess.Zone != "internal" {
			return errors.New("임직원은 사내망에서만 파일을 열 수 있음")
		}
	default:
		return errors.New("알 수 없는 사용자 유형")
	}
	if g.Action == "quarantine_read" && !sess.Has("auditor") {
		return errors.New("격리 파일은 보안감사만 열 수 있음")
	}
	return nil
}

func (s *server) deny(w http.ResponseWriter, r *http.Request, sess seal.Session, target, why string) {
	_ = s.cfg.Audit.Log(r.Context(), audit.By(sess, "열쇠 요청", target, "차단", why))
	httpx.Fail(w, 403, why)
}

type keyReq struct {
	Grant   string `json:"grant"`
	ID      string `json:"id"`
	Wrapped string `json:"wrapped"`
}

func (s *server) check(w http.ResponseWriter, r *http.Request, allowed ...string) (keyReq, seal.Grant, bool) {
	var q keyReq
	if !httpx.ReadJSON(w, r, &q) {
		return q, seal.Grant{}, false
	}
	g, sess, err := s.cfg.Keys.VerifyGrant(q.Grant)
	if err != nil {
		httpx.Fail(w, 401, err.Error())
		return q, g, false
	}
	if !slices.Contains(allowed, g.Action) {
		s.deny(w, r, sess, q.ID, "이 용도로는 쓸 수 없는 허가서")
		return q, g, false
	}
	// 열쇠는 허가서가 가리키는 대상에만 묶인다.
	want := g.VersionID
	if g.Action == "drm" && q.ID != g.VersionID {
		want = g.ExportID
	}
	if q.ID == "" || q.ID != want {
		s.deny(w, r, sess, q.ID, "허가서의 대상과 열쇠의 대상이 다름")
		return q, g, false
	}
	if err := authorize(g, sess); err != nil {
		s.deny(w, r, sess, q.ID, err.Error())
		return q, g, false
	}
	return q, g, true
}

func (s *server) dataKey(w http.ResponseWriter, r *http.Request) {
	q, g, ok := s.check(w, r, "store", "drm")
	if !ok {
		return
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		httpx.Fail(w, 500, "난수 생성 실패")
		return
	}
	wrapped, err := s.wrap(g.Tenant, q.ID, dek)
	if err != nil {
		httpx.Fail(w, 500, "열쇠 감싸기 실패")
		return
	}
	httpx.JSON(w, 200, map[string]string{"dek": base64.StdEncoding.EncodeToString(dek), "wrapped": wrapped})
}

func (s *server) unwrap(w http.ResponseWriter, r *http.Request) {
	q, g, ok := s.check(w, r, "scan", "read", "download", "drm", "quarantine_read")
	if !ok {
		return
	}
	dek, err := s.open(g.Tenant, q.ID, q.Wrapped)
	if err != nil {
		httpx.Fail(w, 403, "이 협력사 열쇠로는 열리지 않는 파일")
		return
	}
	httpx.JSON(w, 200, map[string]string{"dek": base64.StdEncoding.EncodeToString(dek)})
}

// unwrapExport 는 반출본 열쇠를 푼다. 허가서가 아니라 도장 세 개와 수신자 세션을 본다.
func (s *server) unwrapExport(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Session string      `json:"session"`
		Bundle  seal.Bundle `json:"bundle"`
		Wrapped string      `json:"wrapped"`
	}
	if !httpx.ReadJSON(w, r, &q) {
		return
	}
	v, err := s.cfg.Keys.VerifyBundle(q.Session, q.Bundle)
	if err != nil {
		s.deny(w, r, v.Session, v.Approval.ExportID, "반출 도장 검증 실패: "+err.Error())
		return
	}
	dek, err := s.open(v.Approval.Tenant, v.Approval.ExportID, q.Wrapped)
	if err != nil {
		httpx.Fail(w, 403, "이 반출 건의 열쇠가 아님")
		return
	}
	httpx.JSON(w, 200, map[string]string{"dek": base64.StdEncoding.EncodeToString(dek)})
}
