// pft 는 방 하나를 실행한다: pft <audit|kms|vault|scan|view|drm|approval|core|gate|portal|keygen|hash|devstack>
// 설정은 전부 환경 변수로 받는다. 필요한 값이 없으면 시작하지 않는다.
package main

import (
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"pft/internal/approval"
	"pft/internal/audit"
	"pft/internal/core"
	"pft/internal/directory"
	"pft/internal/gate"
	"pft/internal/kms"
	"pft/internal/portal"
	"pft/internal/seal"
	"pft/internal/stack"
	"pft/internal/vault"
	"pft/internal/workshop"
)

func must(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatalf("환경 변수 %s 가 필요합니다", name)
	}
	return v
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func keyring() seal.Keyring {
	var k seal.Keyring
	for name, dst := range map[string]*[]byte{"PUB_IDP": (*[]byte)(&k.IDP), "PUB_CORE": (*[]byte)(&k.Core),
		"PUB_SCAN": (*[]byte)(&k.Scan), "PUB_APPROVAL": (*[]byte)(&k.Approval), "PUB_DRM": (*[]byte)(&k.DRM)} {
		p, err := seal.ParsePub(must(name))
		if err != nil {
			log.Fatalf("%s: %v", name, err)
		}
		*dst = p
	}
	return k
}

func serve(addr string, h http.Handler) {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	log.Printf("listening on %s", addr)
	log.Fatal(srv.ListenAndServe())
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("사용법: pft <서비스>")
	}
	role := os.Args[1]
	listen := os.Getenv("LISTEN")
	if listen == "" {
		listen = ":8080"
	}
	cl := func() *audit.Client { return &audit.Client{URL: must("AUDIT_URL"), Src: role} }
	priv := func() []byte {
		p, err := seal.ParsePriv(must("KEY_PRIVATE"))
		check(err)
		return p
	}

	switch role {
	case "keygen":
		for _, n := range []string{"IDP", "CORE", "SCAN", "APPROVAL", "DRM"} {
			p, pub := seal.NewKey()
			fmt.Printf("%s_PRIVATE=%s\nPUB_%s=%s\n", n, seal.EncodePriv(p), n, seal.EncodePub(pub))
		}
	case "hash":
		fmt.Println(portal.HashPassword(must("PASSWORD")))
	case "audit":
		s, err := audit.Open(must("DATA_DIR"), os.Getenv("WORM_DIR"))
		check(err)
		serve(listen, s.Handler())
	case "kms":
		master, err := base64.StdEncoding.DecodeString(must("KMS_MASTER"))
		check(err)
		h, err := kms.New(kms.Config{Master: master, Keys: keyring(), Audit: cl()})
		check(err)
		serve(listen, h)
	case "vault":
		h, err := vault.New(vault.Config{Dir: must("DATA_DIR"), KMSURL: must("KMS_URL"), Keys: keyring(), Audit: cl()})
		check(err)
		serve(listen, h)
	case "scan":
		var sc workshop.Scanner
		switch {
		case os.Getenv("SCANNER_URL") != "":
			sc = workshop.HTTPScanner{URL: os.Getenv("SCANNER_URL")}
		case os.Getenv("ALLOW_MOCK") == "1":
			log.Print("경고: 모의 보안검사로 실행 중. 운영에서 쓰면 안 됩니다")
			sc = workshop.MockScanner{Deny: []string{"국가핵심기술", "TOP-SECRET"}}
		default:
			log.Fatal("SCANNER_URL 이 필요합니다")
		}
		serve(listen, workshop.NewScan(workshop.ScanConfig{Priv: priv(), Keys: keyring(), VaultURL: must("VAULT_URL"), Scanner: sc, DRM: nasca()}))
	case "view":
		serve(listen, workshop.NewView(workshop.ViewConfig{Keys: keyring(), VaultURL: must("VAULT_URL"), Audit: cl()}))
	case "drm":
		serve(listen, workshop.NewDRM(workshop.DRMConfig{Priv: priv(), Keys: keyring(), VaultURL: must("VAULT_URL"), DRM: nasca()}))
	case "approval":
		serve(listen, approval.New(approval.Config{Priv: priv(), Keys: keyring(), Audit: cl()}))
	case "core":
		db, err := stack.OpenDB(must("DB_PATH"))
		check(err)
		dir, err := directory.Load(must("DIRECTORY_FILE"))
		check(err)
		c, err := core.New(core.Config{DB: db, Priv: priv(), Keys: keyring(), Dir: dir, VaultURL: must("VAULT_URL"), ScanURL: must("SCAN_URL"),
			ViewURL: must("VIEW_URL"), DRMURL: must("DRM_URL"), ApprovalURL: must("APPROVAL_URL"), AuditURL: must("AUDIT_URL"), Audit: cl()})
		check(err)
		internal := os.Getenv("LISTEN_INTERNAL")
		if internal == "" {
			internal = ":8081"
		}
		go serve(internal, c.Internal())
		serve(listen, c.API())
	case "gate":
		serve(listen, gate.New(gate.Config{CoreInternalURL: must("CORE_INTERNAL_URL"), VaultURL: must("VAULT_URL"), Keys: keyring(), Audit: cl(),
			TrustProxy: os.Getenv("TRUST_PROXY") == "1"}))
	case "portal":
		dir, err := directory.Load(must("DIRECTORY_FILE"))
		check(err)
		creds, err := portal.LoadCreds(must("CREDENTIALS_FILE"))
		check(err)
		p := priv()
		k := keyring()
		h, err := portal.New(portal.Config{Dir: dir, Creds: creds, Priv: p, Pub: k.IDP, CoreURL: must("CORE_URL"), Audit: cl(),
			TrustProxy: os.Getenv("TRUST_PROXY") == "1", SecureCookie: os.Getenv("INSECURE_COOKIE") != "1"})
		check(err)
		serve(listen, h)
	case "devstack":
		devstack()
	default:
		log.Fatalf("알 수 없는 서비스 %q", role)
	}
}

// nasca 는 NASCA 어댑터를 고른다. 실제 NASCA 연동 구현은 아직 없다.
func nasca() workshop.DRM {
	if os.Getenv("ALLOW_MOCK") != "1" {
		log.Fatal("NASCA 연동 어댑터가 아직 없습니다. 개발 환경에서만 ALLOW_MOCK=1 로 실행하세요")
	}
	log.Print("경고: 모의 NASCA 로 실행 중. 반출본에 실제 보호가 걸리지 않습니다")
	return workshop.MockNASCA{}
}

// devstack 은 모든 방을 한 프로세스로 띄운다. 로컬에서 흐름을 확인할 때만 쓴다.
func devstack() {
	const pw, totp = "dev-password", "JBSWY3DPEHPK3PXP"
	dirJSON := `{"internal_cidrs":["127.0.0.0/8","::1/128"],
 "partners":[{"id":"alpha","name":"알파설비","rbs_cidrs":["127.0.0.0/8"],"contract_end":"2099-12-31"}],
 "users":[{"id":"owner","name":"김소유","type":"employee"},{"id":"boss","name":"박결재","type":"employee"},
  {"id":"auditor","name":"이감사","type":"employee","roles":["auditor"]},{"id":"akim","name":"알파 김","type":"partner","partner":"alpha"}]}`
	h := portal.HashPassword(pw)
	creds := map[string]portal.Cred{}
	for _, id := range []string{"owner", "boss", "auditor", "akim"} {
		creds[id] = portal.Cred{Hash: h, TOTP: totp}
	}
	dir, err := os.MkdirTemp("", "pft-dev-")
	check(err)
	s, err := stack.Start(stack.Options{DataDir: dir, Directory: []byte(dirJSON), Creds: creds, Listen: "127.0.0.1:8080"})
	check(err)
	fmt.Printf("개발용 실행 (운영 사용 금지)\n  포털   %s\n  반출구 %s\n  자료   %s\n  계정   owner, boss, auditor, akim / 비밀번호 %s / 협력사 OTP 비밀값 %s\n", s.Portal, s.Gate, dir, pw, totp)
	select {}
}
