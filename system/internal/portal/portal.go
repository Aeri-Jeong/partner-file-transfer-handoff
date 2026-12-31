// Package portal 은 로비다. 임직원과 협력사가 같은 주소로 들어와 본인 확인을 받는다.
//
// 로비에는 파일도 파일 열쇠도 없다. 하는 일은 셋뿐이다: 접속 위치 확인, 로그인,
// 서명된 세션을 붙여 사무실로 요청을 넘기는 것.
//
// 운영에서는 임직원 로그인을 사내 SSO 로, 세션 서명을 IdP 로 바꾼다(Authenticator 교체).
package portal

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"pft/internal/audit"
	"pft/internal/directory"
	"pft/internal/gate"
	"pft/internal/httpx"
	"pft/internal/seal"
)

const (
	idleTimeout = 30 * time.Minute // 입력이 없으면 로그아웃
	maxSession  = 8 * time.Hour    // 최초 로그인 후 최대 유지
	maxFails    = 5                // 연속 실패 시 잠금
	lockFor     = 15 * time.Minute
	pbkdfIter   = 210_000
)

// Cred 는 개발용 계정 정보다. Hash 는 "salt$hash"(base64, PBKDF2-SHA256), TOTP 는 base32 비밀값.
type Cred struct {
	Hash string `json:"hash"`
	TOTP string `json:"totp,omitempty"`
}

type Config struct {
	Dir          *directory.Directory
	Creds        map[string]Cred
	Priv         ed25519.PrivateKey // 세션 서명 열쇠(IdP 역할)
	Pub          ed25519.PublicKey
	CoreURL      string
	Audit        *audit.Client
	TrustProxy   bool
	SecureCookie bool
}

type server struct {
	cfg   Config
	proxy *httputil.ReverseProxy
	mu    sync.Mutex
	fails map[string]*failState
}

type failState struct {
	n     int
	until time.Time
}

func LoadCreds(path string) (map[string]Cred, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]Cred{}
	return out, json.Unmarshal(b, &out)
}

func New(cfg Config) (http.Handler, error) {
	core, err := url.Parse(cfg.CoreURL)
	if err != nil {
		return nil, err
	}
	s := &server{cfg: cfg, fails: map[string]*failState{}}
	s.proxy = &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(core)
		// 사용자가 보낸 신원 헤더는 버리고, 로비가 확인한 세션만 붙인다.
		pr.Out.Header.Del("Cookie")
		pr.Out.Header.Set("X-Session", pr.In.Header.Get("X-Verified-Session"))
		pr.Out.Header.Del("X-Verified-Session")
	}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) { s.login(w, r, false) })
	// 사외에서 반출 파일을 받으려는 협력사용. 인그레스에서 반출 전용 주소에만 연결한다.
	mux.HandleFunc("POST /export-login", func(w http.ResponseWriter, r *http.Request) { s.login(w, r, true) })
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("/api/", s.api)
	return mux, nil
}

func (s *server) log(r *http.Request, e audit.Event) { _ = s.cfg.Audit.Log(r.Context(), e) }

func (s *server) locked(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fails[id]
	return f != nil && time.Now().Before(f.until)
}

func (s *server) fail(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fails[id]
	if f == nil {
		f = &failState{}
		s.fails[id] = f
	}
	f.n++
	if f.n >= maxFails {
		f.n, f.until = 0, time.Now().Add(lockFor)
	}
}

func (s *server) login(w http.ResponseWriter, r *http.Request, external bool) {
	ip := httpx.ClientIP(r, s.cfg.TrustProxy)
	blocked := func(id, why string) {
		s.log(r, audit.Event{Actor: id, IP: ip, Action: "접속 차단", Result: "차단", Detail: why})
		httpx.Fail(w, 403, "접속이 허용되지 않은 위치입니다")
	}
	// 등록된 위치가 아니면 계정을 확인하기도 전에 막는다.
	if !external && !s.cfg.Dir.InInternal(ip) && !s.cfg.Dir.InAnyRBS(ip) {
		blocked("", "등록되지 않은 IP")
		return
	}
	var q struct{ ID, Password, OTP string }
	if !httpx.ReadJSON(w, r, &q) {
		return
	}
	if s.locked(q.ID) {
		s.log(r, audit.Event{Actor: q.ID, IP: ip, Action: "로그인", Result: "차단", Detail: "계정 잠금 중"})
		httpx.Fail(w, 429, "로그인 실패가 반복되어 계정이 잠겼습니다")
		return
	}
	u, usable := s.cfg.Dir.Usable(q.ID, time.Now())
	cred := s.cfg.Creds[q.ID]
	okPw := checkPassword(cred.Hash, q.Password)
	okOTP := u.Type != "partner" || (cred.TOTP != "" && checkTOTP(cred.TOTP, q.OTP, time.Now()))
	if !usable || !okPw || !okOTP {
		s.fail(q.ID)
		s.log(r, audit.Event{Actor: q.ID, IP: ip, Action: "로그인", Result: "실패", Detail: "계정 또는 인증 정보 불일치"})
		httpx.Fail(w, 401, "계정 또는 인증 정보가 올바르지 않습니다")
		return
	}
	var zone string
	switch {
	case u.Type == "employee" && !external && s.cfg.Dir.InInternal(ip):
		zone = "internal"
	case u.Type == "partner" && external:
		zone = "external"
	case u.Type == "partner":
		if p, _ := s.cfg.Dir.Partner(u.Partner); p != nil && p.InRBS(ip) {
			zone = "rbs"
		}
	}
	if zone == "" {
		blocked(u.ID, "이 계정에 허용되지 않은 접속 경로")
		return
	}
	now := time.Now()
	sess := seal.Session{Sub: u.ID, Name: u.Name, UType: u.Type, Tenant: u.Partner, Roles: u.Roles, IP: ip, Zone: zone,
		Iat0: now.Unix(), Exp: now.Add(idleTimeout).Unix(), JTI: seal.NewID("s")}
	s.setCookie(w, seal.Sign(s.cfg.Priv, seal.KSession, sess), idleTimeout)
	s.mu.Lock()
	delete(s.fails, u.ID)
	s.mu.Unlock()
	s.log(r, audit.By(sess, "로그인", "", "성공", ""))
	httpx.JSON(w, 200, map[string]any{"id": u.ID, "name": u.Name, "type": u.Type, "zone": zone, "roles": u.Roles})
}

func (s *server) setCookie(w http.ResponseWriter, tok string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: gate.SessionCookie, Value: tok, Path: "/", HttpOnly: true,
		Secure: s.cfg.SecureCookie, SameSite: http.SameSiteStrictMode, MaxAge: int(ttl.Seconds())})
}

func (s *server) session(r *http.Request) (seal.Session, string, bool) {
	var sess seal.Session
	c, err := r.Cookie(gate.SessionCookie)
	if err != nil || seal.Verify(s.cfg.Pub, seal.KSession, c.Value, &sess) != nil {
		return sess, "", false
	}
	// 세션은 로그인한 IP 에 묶인다.
	if sess.IP != httpx.ClientIP(r, s.cfg.TrustProxy) {
		return sess, "", false
	}
	return sess, c.Value, true
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	if sess, _, ok := s.session(r); ok {
		s.log(r, audit.By(sess, "로그아웃", "", "성공", ""))
	}
	s.setCookie(w, "", -time.Second)
	w.WriteHeader(204)
}

func (s *server) api(w http.ResponseWriter, r *http.Request) {
	sess, tok, ok := s.session(r)
	if !ok {
		httpx.Fail(w, 401, "로그인이 필요합니다")
		return
	}
	// 다른 사이트가 사용자 몰래 보낸 요청(CSRF)을 막는다.
	if r.Method != "GET" && r.Method != "HEAD" && r.Header.Get("X-Requested-With") == "" {
		httpx.Fail(w, 403, "허용되지 않은 요청 형식")
		return
	}
	// 사용 중이면 세션을 연장하되, 최초 로그인 후 최대 시간은 넘기지 않는다.
	now := time.Now()
	if time.Unix(sess.Exp, 0).Sub(now) < idleTimeout-5*time.Minute && now.Sub(time.Unix(sess.Iat0, 0)) < maxSession {
		sess.Exp = now.Add(idleTimeout).Unix()
		tok = seal.Sign(s.cfg.Priv, seal.KSession, sess)
		s.setCookie(w, tok, idleTimeout)
	}
	r.Header.Set("X-Verified-Session", tok)
	s.proxy.ServeHTTP(w, r)
}

// ---- 개발용 인증 수단 ----

func HashPassword(pw string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	h, _ := pbkdf2.Key(sha256.New, pw, salt, pbkdfIter, 32)
	return base64.StdEncoding.EncodeToString(salt) + "$" + base64.StdEncoding.EncodeToString(h)
}

func checkPassword(stored, pw string) bool {
	parts := strings.Split(stored, "$")
	salt, want := make([]byte, 16), make([]byte, 32)
	valid := false
	if len(parts) == 2 {
		s1, e1 := base64.StdEncoding.DecodeString(parts[0])
		w1, e2 := base64.StdEncoding.DecodeString(parts[1])
		if e1 == nil && e2 == nil && len(w1) == 32 {
			salt, want, valid = s1, w1, true
		}
	}
	// 계정이 없어도 같은 시간이 걸리게 계산한다.
	got, _ := pbkdf2.Key(sha256.New, pw, salt, pbkdfIter, 32)
	return subtle.ConstantTimeCompare(got, want) == 1 && valid
}

// TOTP 는 RFC 6238(30초, 6자리) 코드를 만든다.
func TOTP(secretB32 string, t time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(secretB32, "=")))
	if err != nil {
		return ""
	}
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], uint64(t.Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(c[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}

func checkTOTP(secret, code string, now time.Time) bool {
	for _, d := range []time.Duration{0, -30 * time.Second, 30 * time.Second} {
		want := TOTP(secret, now.Add(d))
		if want != "" && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}
