// Package stack 은 모든 방을 한 프로세스에 띄운다. 개발과 통합 시험에만 쓴다.
package stack

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"net"
	"net/http"
	"path/filepath"

	_ "modernc.org/sqlite"

	"pft/internal/approval"
	"pft/internal/audit"
	"pft/internal/core"
	"pft/internal/directory"
	"pft/internal/gate"
	"pft/internal/kms"
	"pft/internal/portal"
	"pft/internal/seal"
	"pft/internal/vault"
	"pft/internal/workshop"
)

type Options struct {
	DataDir   string
	Directory []byte
	Creds     map[string]portal.Cred
	Scanner   workshop.Scanner
	Listen    string // 로비 주소. 비우면 임의 포트
}

type Stack struct {
	Portal, Gate, Vault, KMS, Audit, CoreInternal, Scan, View, DRM, Approval string
	Keys                                                                     seal.Keyring
	// 시험에서 "이 방이 뚫렸다"를 재현할 때 쓰는 개인키
	CorePriv, IDPPriv, ScanPriv, ApprovalPriv, DRMPriv ed25519.PrivateKey
	closers                                            []func()
}

func (s *Stack) Close() {
	for _, c := range s.closers {
		c()
	}
}

func (s *Stack) serve(addr string, h http.Handler) (string, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	s.closers = append(s.closers, func() { srv.Close() })
	return "http://" + ln.Addr().String(), nil
}

func OpenDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, db.Ping()
}

func Start(o Options) (*Stack, error) {
	s := &Stack{}
	fail := func(err error) (*Stack, error) { s.Close(); return nil, err }
	dir, err := directory.Parse(o.Directory)
	if err != nil {
		return fail(err)
	}
	var idpPub, corePub, scanPub, apPub, drmPub ed25519.PublicKey
	s.IDPPriv, idpPub = seal.NewKey()
	s.CorePriv, corePub = seal.NewKey()
	s.ScanPriv, scanPub = seal.NewKey()
	s.ApprovalPriv, apPub = seal.NewKey()
	s.DRMPriv, drmPub = seal.NewKey()
	s.Keys = seal.Keyring{IDP: idpPub, Core: corePub, Scan: scanPub, Approval: apPub, DRM: drmPub}

	au, err := audit.Open(filepath.Join(o.DataDir, "audit"), filepath.Join(o.DataDir, "worm"))
	if err != nil {
		return fail(err)
	}
	if s.Audit, err = s.serve("", au.Handler()); err != nil {
		return fail(err)
	}
	cl := func(src string) *audit.Client { return &audit.Client{URL: s.Audit, Src: src} }

	master := make([]byte, 32)
	_, _ = rand.Read(master)
	kh, err := kms.New(kms.Config{Master: master, Keys: s.Keys, Audit: cl("kms")})
	if err != nil {
		return fail(err)
	}
	if s.KMS, err = s.serve("", kh); err != nil {
		return fail(err)
	}
	vh, err := vault.New(vault.Config{Dir: filepath.Join(o.DataDir, "vault"), KMSURL: s.KMS, Keys: s.Keys, Audit: cl("vault")})
	if err != nil {
		return fail(err)
	}
	if s.Vault, err = s.serve("", vh); err != nil {
		return fail(err)
	}
	sc := o.Scanner
	if sc == nil {
		sc = workshop.MockScanner{Deny: []string{"국가핵심기술", "TOP-SECRET"}, ErrorOn: "SCAN-ERROR"}
	}
	if s.Scan, err = s.serve("", workshop.NewScan(workshop.ScanConfig{Priv: s.ScanPriv, Keys: s.Keys, VaultURL: s.Vault, Scanner: sc, DRM: workshop.MockNASCA{}})); err != nil {
		return fail(err)
	}
	if s.View, err = s.serve("", workshop.NewView(workshop.ViewConfig{Keys: s.Keys, VaultURL: s.Vault, Audit: cl("view")})); err != nil {
		return fail(err)
	}
	if s.DRM, err = s.serve("", workshop.NewDRM(workshop.DRMConfig{Priv: s.DRMPriv, Keys: s.Keys, VaultURL: s.Vault, DRM: workshop.MockNASCA{}})); err != nil {
		return fail(err)
	}
	if s.Approval, err = s.serve("", approval.New(approval.Config{Priv: s.ApprovalPriv, Keys: s.Keys, Audit: cl("approval")})); err != nil {
		return fail(err)
	}
	db, err := OpenDB(filepath.Join(o.DataDir, "core.db"))
	if err != nil {
		return fail(err)
	}
	s.closers = append(s.closers, func() { db.Close() })
	co, err := core.New(core.Config{DB: db, Priv: s.CorePriv, Keys: s.Keys, Dir: dir, VaultURL: s.Vault, ScanURL: s.Scan, ViewURL: s.View,
		DRMURL: s.DRM, ApprovalURL: s.Approval, AuditURL: s.Audit, Audit: cl("core")})
	if err != nil {
		return fail(err)
	}
	coreURL, err := s.serve("", co.API())
	if err != nil {
		return fail(err)
	}
	if s.CoreInternal, err = s.serve("", co.Internal()); err != nil {
		return fail(err)
	}
	if s.Gate, err = s.serve("", gate.New(gate.Config{CoreInternalURL: s.CoreInternal, VaultURL: s.Vault, Keys: s.Keys, Audit: cl("gate"), TrustProxy: true})); err != nil {
		return fail(err)
	}
	ph, err := portal.New(portal.Config{Dir: dir, Creds: o.Creds, Priv: s.IDPPriv, Pub: idpPub, CoreURL: coreURL, Audit: cl("portal"), TrustProxy: true})
	if err != nil {
		return fail(err)
	}
	if s.Portal, err = s.serve(o.Listen, ph); err != nil {
		return fail(err)
	}
	return s, nil
}
