// Package seal 은 서비스 사이를 오가는 서명된 증서(세션, 허가서, 도장)를 만들고 검증한다.
//
// 각 증서는 서로 다른 열쇠로 서명된다. 한 서비스가 뚫려도 다른 서비스의 증서는 위조할 수 없다.
//
//	세션(session)   - 로그인 시 IdP(로비)가 서명. "이 사람이 누구인가"
//	허가서(grant)   - 사무실(core)이 서명. "이 사람이 이 파일에 이 행위를 해도 된다"
//	검사 도장(scan) - 검사실이 서명. "이 내용(sha256)은 검사를 통과/실패했다"
//	결재 도장       - 결재 시스템이 서명. "이 반출 건을 승인했다"
//	DRM 도장        - DRM 처리실이 서명. "이 반출본에 잠금을 걸었다"
package seal

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type Kind string

const (
	KSession   Kind = "session"
	KGrant     Kind = "grant"
	KScan      Kind = "scan"
	KExportReq Kind = "exportreq"
	KApproval  Kind = "approval"
	KDRM       Kind = "drm"
)

var (
	ErrInvalid = errors.New("서명이 올바르지 않은 증서")
	ErrExpired = errors.New("만료된 증서")
)

type expirer interface{ expiry() int64 }

var b64 = base64.RawURLEncoding

// Sign 은 claims 를 kind 종류의 증서로 서명한다. 종류가 서명 대상에 포함되므로
// 한 종류의 증서를 다른 종류로 바꿔 쓸 수 없다.
func Sign(priv ed25519.PrivateKey, kind Kind, claims any) string {
	body, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	b := b64.EncodeToString(body)
	sig := ed25519.Sign(priv, []byte("pft1."+string(kind)+"."+b))
	return string(kind) + "." + b + "." + b64.EncodeToString(sig)
}

// Verify 는 서명, 종류, 만료를 확인하고 out 에 내용을 채운다.
func Verify(pub ed25519.PublicKey, kind Kind, tok string, out any) error {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[0] != string(kind) || len(pub) != ed25519.PublicKeySize {
		return ErrInvalid
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(pub, []byte("pft1."+parts[0]+"."+parts[1]), sig) {
		return ErrInvalid
	}
	body, err := b64.DecodeString(parts[1])
	if err != nil {
		return ErrInvalid
	}
	if err := json.Unmarshal(body, out); err != nil {
		return ErrInvalid
	}
	if e, ok := out.(expirer); ok {
		if exp := e.expiry(); exp == 0 || time.Now().Unix() > exp {
			return ErrExpired
		}
	}
	return nil
}

// Session 은 로그인한 사람의 신원이다.
type Session struct {
	Sub    string   `json:"sub"`
	Name   string   `json:"name"`
	UType  string   `json:"utype"`  // employee | partner
	Tenant string   `json:"tenant"` // 협력사 ID (임직원은 빈 값)
	Roles  []string `json:"roles"`  // sysadmin | auditor
	IP     string   `json:"ip"`
	Zone   string   `json:"zone"` // internal | rbs | external
	Iat0   int64    `json:"iat0"` // 최초 로그인 시각
	Exp    int64    `json:"exp"`
	JTI    string   `json:"jti"`
}

func (s *Session) expiry() int64       { return s.Exp }
func (s Session) Has(role string) bool { return slices.Contains(s.Roles, role) }

// Grant 는 특정 사람이 특정 버전에 특정 행위를 하도록 사무실이 내준 허가서다.
// 사람의 세션 원문을 그대로 품고 있어, 받는 쪽이 신원을 독립적으로 다시 확인한다.
type Grant struct {
	Session   string `json:"session"`
	Action    string `json:"action"` // store | scan | read | download | drm | delete | quarantine_read
	FileID    string `json:"file_id"`
	VersionID string `json:"version_id"`
	Tenant    string `json:"tenant"` // 파일이 속한 협력사(열쇠 구분)
	SHA256    string `json:"sha256"`
	ExportID  string `json:"export_id,omitempty"`
	Exp       int64  `json:"exp"`
	JTI       string `json:"jti"`
}

func (g *Grant) expiry() int64 { return g.Exp }

type ScanStamp struct {
	VersionID string `json:"version_id"`
	SHA256    string `json:"sha256"`
	Result    string `json:"result"` // pass | fail
	Reason    string `json:"reason"`
	Engine    string `json:"engine"`
	Purpose   string `json:"purpose"` // upload | export
	ExportID  string `json:"export_id,omitempty"`
	At        int64  `json:"at"`
}

// ExportReq 는 사무실이 결재 시스템에 올리는 반출 결재 요청이다.
type ExportReq struct {
	ExportID     string   `json:"export_id"`
	VersionID    string   `json:"version_id"`
	SHA256       string   `json:"sha256"`
	Tenant       string   `json:"tenant"`
	Requester    string   `json:"requester"`
	Approver     string   `json:"approver"`
	Recipients   []string `json:"recipients"`
	ExpiresAt    int64    `json:"expires_at"`
	MaxDownloads int      `json:"max_downloads"`
	Exp          int64    `json:"exp"`
}

func (e *ExportReq) expiry() int64 { return e.Exp }

type ApprovalStamp struct {
	ExportID     string   `json:"export_id"`
	VersionID    string   `json:"version_id"`
	SHA256       string   `json:"sha256"`
	Tenant       string   `json:"tenant"`
	Requester    string   `json:"requester"`
	Approver     string   `json:"approver"`
	Recipients   []string `json:"recipients"`
	ExpiresAt    int64    `json:"expires_at"`
	MaxDownloads int      `json:"max_downloads"`
	At           int64    `json:"at"`
}

type DRMStamp struct {
	ExportID   string   `json:"export_id"`
	VersionID  string   `json:"version_id"`
	SrcSHA256  string   `json:"src_sha256"`
	OutSHA256  string   `json:"out_sha256"`
	Tenant     string   `json:"tenant"`
	Recipients []string `json:"recipients"`
	At         int64    `json:"at"`
}

// Keyring 은 검증에 쓰는 공개키 묶음이다. 개인키는 각 서비스만 따로 갖는다.
type Keyring struct {
	IDP, Core, Scan, Approval, DRM ed25519.PublicKey
}

// VerifyGrant 는 허가서와 그 안의 세션을 각각의 열쇠로 확인한다.
func (k Keyring) VerifyGrant(tok string) (Grant, Session, error) {
	var g Grant
	var s Session
	if err := Verify(k.Core, KGrant, tok, &g); err != nil {
		return g, s, fmt.Errorf("허가서: %w", err)
	}
	if err := Verify(k.IDP, KSession, g.Session, &s); err != nil {
		return g, s, fmt.Errorf("허가서 안의 세션: %w", err)
	}
	return g, s, nil
}

// Bundle 은 반출구를 통과하는 데 필요한 도장 세 개다.
type Bundle struct {
	Scan     string `json:"scan"`
	Approval string `json:"approval"`
	DRM      string `json:"drm"`
}

type VerifiedBundle struct {
	Session  Session
	Scan     ScanStamp
	Approval ApprovalStamp
	DRM      DRMStamp
}

// VerifyBundle 은 반출의 불변식이다. 반출구와 금고가 각자 독립적으로 호출한다.
// 사무실(core)의 서명은 여기에 하나도 쓰이지 않는다.
func (k Keyring) VerifyBundle(sessionTok string, b Bundle) (VerifiedBundle, error) {
	var v VerifiedBundle
	if err := Verify(k.IDP, KSession, sessionTok, &v.Session); err != nil {
		return v, fmt.Errorf("세션: %w", err)
	}
	if err := Verify(k.Scan, KScan, b.Scan, &v.Scan); err != nil {
		return v, fmt.Errorf("검사 도장: %w", err)
	}
	if err := Verify(k.Approval, KApproval, b.Approval, &v.Approval); err != nil {
		return v, fmt.Errorf("결재 도장: %w", err)
	}
	if err := Verify(k.DRM, KDRM, b.DRM, &v.DRM); err != nil {
		return v, fmt.Errorf("DRM 도장: %w", err)
	}
	a, sc, d, s := v.Approval, v.Scan, v.DRM, v.Session
	switch {
	case a.ExportID == "" || a.SHA256 == "" || a.Tenant == "":
		return v, errors.New("결재 도장에 필수 항목이 없음")
	case sc.Result != "pass" || sc.Purpose != "export":
		return v, errors.New("반출용 검사를 통과하지 않음")
	case sc.ExportID != a.ExportID || d.ExportID != a.ExportID:
		return v, errors.New("도장들의 반출 건 번호가 서로 다름")
	case sc.VersionID != a.VersionID || d.VersionID != a.VersionID:
		return v, errors.New("도장들의 파일 버전이 서로 다름")
	case sc.SHA256 != a.SHA256 || d.SrcSHA256 != a.SHA256:
		return v, errors.New("검사·결재·잠금 대상의 내용이 서로 다름")
	case d.Tenant != a.Tenant || !sameSet(d.Recipients, a.Recipients):
		return v, errors.New("잠금 정책이 결재 내용과 다름")
	case a.Requester == a.Approver:
		return v, errors.New("본인 신청 건을 본인이 결재함")
	case time.Now().Unix() > a.ExpiresAt:
		return v, errors.New("반출 유효기간 만료")
	case s.UType != "partner" || s.Tenant != a.Tenant:
		return v, errors.New("수신 협력사 소속이 아님")
	case !slices.Contains(a.Recipients, s.Sub):
		return v, errors.New("지정된 수신자가 아님")
	}
	return v, nil
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// NewKey 는 새 서명 열쇠를 만든다. (개인키 seed, 공개키) base64.
func NewKey() (ed25519.PrivateKey, ed25519.PublicKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return priv, pub
}

func EncodePriv(p ed25519.PrivateKey) string { return base64.StdEncoding.EncodeToString(p.Seed()) }
func EncodePub(p ed25519.PublicKey) string   { return base64.StdEncoding.EncodeToString(p) }

func ParsePriv(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("개인키 형식 오류")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

func ParsePub(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("공개키 형식 오류")
	}
	return ed25519.PublicKey(b), nil
}

// NewID 는 추측할 수 없는 식별자를 만든다.
func NewID(prefix string) string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b)
}
