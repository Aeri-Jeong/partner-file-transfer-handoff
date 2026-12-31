// 통합 시험. 모든 방을 띄우고 정상 업무와 침투 시나리오를 실제 HTTP 로 돌린다.
// "이 방이 뚫렸다"는 상황은 그 방의 서명 열쇠로 위조 증서를 만들어 재현한다.
package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pft/internal/gate"
	"pft/internal/httpx"
	"pft/internal/portal"
	"pft/internal/seal"
	"pft/internal/stack"
)

const (
	ipInternal = "10.1.1.1"
	ipAlphaRBS = "172.16.10.5"
	ipBetaRBS  = "172.16.20.5"
	ipOutside  = "203.0.113.9"
	password   = "correct horse battery staple"
	totpSecret = "JBSWY3DPEHPK3PXP"
)

const dirJSON = `{
 "internal_cidrs": ["10.0.0.0/8"],
 "partners": [
  {"id":"alpha","name":"알파설비","rbs_cidrs":["172.16.10.0/24"],"contract_end":"2099-12-31"},
  {"id":"beta","name":"베타장비","rbs_cidrs":["172.16.20.0/24"],"contract_end":"2099-12-31"}],
 "users": [
  {"id":"owner","name":"김소유","type":"employee"},
  {"id":"boss","name":"박결재","type":"employee"},
  {"id":"auditor","name":"이감사","type":"employee","roles":["auditor"]},
  {"id":"admin","name":"최관리","type":"employee","roles":["sysadmin"]},
  {"id":"akim","name":"알파 김","type":"partner","partner":"alpha"},
  {"id":"alee","name":"알파 이","type":"partner","partner":"alpha"},
  {"id":"bpark","name":"베타 박","type":"partner","partner":"beta"}]}`

var pwHash = portal.HashPassword(password)

type env struct {
	t   *testing.T
	s   *stack.Stack
	dir string
}

func start(t *testing.T) *env {
	t.Helper()
	creds := map[string]portal.Cred{}
	for _, id := range []string{"owner", "boss", "auditor", "admin", "akim", "alee", "bpark"} {
		creds[id] = portal.Cred{Hash: pwHash, TOTP: totpSecret}
	}
	dir := t.TempDir()
	s, err := stack.Start(stack.Options{DataDir: dir, Directory: []byte(dirJSON), Creds: creds})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return &env{t, s, dir}
}

type client struct {
	e      *env
	ip     string
	cookie string
}

func (e *env) loginAs(id, ip string, external bool) (*client, int) {
	c := &client{e: e, ip: ip}
	path := "/login"
	if external {
		path = "/export-login"
	}
	body, _ := json.Marshal(map[string]string{"id": id, "password": password, "otp": portal.TOTP(totpSecret, time.Now())})
	req, _ := http.NewRequest("POST", e.s.Portal+path, bytes.NewReader(body))
	req.Header.Set("X-Forwarded-For", ip)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, ck := range resp.Cookies() {
		if ck.Name == gate.SessionCookie {
			c.cookie = ck.Value
		}
	}
	return c, resp.StatusCode
}

func (e *env) login(id, ip string) *client {
	e.t.Helper()
	c, code := e.loginAs(id, ip, false)
	if code != 200 {
		e.t.Fatalf("%s 로그인 실패: %d", id, code)
	}
	return c
}

func (c *client) send(method, url string, ctype string, body io.Reader) (int, []byte, http.Header) {
	req, _ := http.NewRequest(method, url, body)
	req.Header.Set("X-Forwarded-For", c.ip)
	req.Header.Set("X-Requested-With", "test")
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: gate.SessionCookie, Value: c.cookie})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

func (c *client) do(method, path string, in any) (int, []byte) {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	code, b, _ := c.send(method, c.e.s.Portal+path, "application/json", body)
	return code, b
}

func (c *client) get(path string, out any) int {
	code, b := c.do("GET", path, nil)
	if out != nil && code == 200 {
		if err := json.Unmarshal(b, out); err != nil {
			c.e.t.Fatalf("%s 응답 해석 실패: %v", path, err)
		}
	}
	return code
}

func (c *client) upload(path string, fields map[string]string, name, content string) (int, map[string]string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", name)
	_, _ = fw.Write([]byte(content))
	mw.Close()
	code, b, _ := c.send("POST", c.e.s.Portal+path, mw.FormDataContentType(), &buf)
	out := map[string]string{}
	_ = json.Unmarshal(b, &out)
	return code, out
}

func (c *client) download(exportID string) (int, []byte) {
	code, b, _ := c.send("GET", c.e.s.Gate+"/exports/"+exportID+"/download", "", nil)
	return code, b
}

func in(d time.Duration) string { return time.Now().Add(d).Format(time.RFC3339) }

type fileView struct {
	ID, Status string
	Current    string `json:"current_version"`
	Versions   []struct {
		ID, Status, SHA256 string
		Reason             string `json:"reject_reason"`
	}
}

// waitFile 은 검사가 끝날 때까지 기다린다.
func (e *env) waitFile(owner *client, id string, versions int) fileView {
	e.t.Helper()
	for i := 0; i < 200; i++ {
		var f fileView
		if owner.get("/api/files/"+id, &f) == 200 && len(f.Versions) >= versions {
			done := f.Status != "SCANNING"
			for _, v := range f.Versions {
				done = done && v.Status != "SCANNING"
			}
			if done {
				return f
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatal("검사가 끝나지 않음")
	return fileView{}
}

func (e *env) waitExport(c *client, box, id, not string) string {
	e.t.Helper()
	for i := 0; i < 200; i++ {
		var list []struct{ ID, Status string }
		c.get("/api/exports?box="+box, &list)
		for _, x := range list {
			if x.ID == id && x.Status != not {
				return x.Status
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatal("반출 상태가 바뀌지 않음")
	return ""
}

// setup 은 owner 가 알파설비 공간에 정상 파일을 올리고 akim 에게 공유한 상태를 만든다.
func (e *env) setup(content string, perms ...string) (owner *client, fileID string, f fileView) {
	e.t.Helper()
	owner = e.login("owner", ipInternal)
	code, b := owner.do("POST", "/api/spaces", map[string]string{"name": "알파 협업", "partner_id": "alpha"})
	if code != 201 {
		e.t.Fatalf("공간 생성 실패 %d %s", code, b)
	}
	var sp struct{ ID string }
	_ = json.Unmarshal(b, &sp)
	if len(perms) == 0 {
		perms = []string{"view", "download"}
	}
	shares, _ := json.Marshal([]map[string]any{{"user_id": "akim", "perms": perms, "expires_at": in(24 * time.Hour)}})
	code, out := owner.upload("/api/files", map[string]string{"space_id": sp.ID, "shares": string(shares)}, "설비로그.txt", content)
	if code != 201 {
		e.t.Fatalf("업로드 실패 %d %v", code, out)
	}
	return owner, out["id"], e.waitFile(owner, out["id"], 1)
}

func want(t *testing.T, what string, got, expect int) {
	t.Helper()
	if got != expect {
		t.Fatalf("%s: 상태 코드 %d, 기대값 %d", what, got, expect)
	}
}

// ---- 정상 업무와 협력사 사이의 벽 ----

func TestShareViewAndTenantWall(t *testing.T) {
	e := start(t)
	owner, id, f := e.setup("정상 설비 로그 2026-12-31")
	if f.Status != "ACTIVE" {
		t.Fatalf("검사 통과 후 정상이어야 함: %s", f.Status)
	}
	akim := e.login("akim", ipAlphaRBS)
	var list []fileView
	akim.get("/api/files", &list)
	if len(list) != 1 || list[0].ID != id {
		t.Fatalf("공유받은 협력사에게 파일이 보여야 함: %+v", list)
	}
	code, body, hdr := akim.send("GET", e.s.Portal+"/api/files/"+id+"/content", "", nil)
	want(t, "공유받은 협력사의 열람", code, 200)
	if string(body) != "정상 설비 로그 2026-12-31" {
		t.Fatalf("내용이 다름: %q", body)
	}
	if !strings.Contains(hdr.Get("X-Watermark"), "akim") {
		t.Fatalf("워터마크에 사용자 ID 가 있어야 함: %q", hdr.Get("X-Watermark"))
	}
	code, _ = akim.do("GET", "/api/files/"+id+"/content?mode=download", nil)
	want(t, "다운로드 권한이 있는 협력사의 RBS 내 다운로드", code, 200)

	// 다른 협력사
	bpark := e.login("bpark", ipBetaRBS)
	bpark.get("/api/files", &list)
	if len(list) != 0 {
		t.Fatal("다른 협력사에게 파일이 보이면 안 됨")
	}
	code, _ = bpark.do("GET", "/api/files/"+id+"/content", nil)
	want(t, "다른 협력사의 열람", code, 403)
	code, _ = owner.do("POST", "/api/files/"+id+"/shares", map[string]any{"user_id": "bpark", "perms": []string{"view"}, "expires_at": in(time.Hour)})
	want(t, "알파 공간 파일을 베타 직원에게 공유", code, 400)
	code, _ = owner.do("POST", "/api/files/"+id+"/shares", map[string]any{"user_id": "alee", "perms": []string{"view"}})
	want(t, "만료일 없는 공유", code, 400)

	// 사외에서 접속한 협력사는 사내 파일을 볼 수 없다
	out, code := e.loginAs("akim", ipOutside, true)
	want(t, "사외 반출 수신용 로그인", code, 200)
	code, _ = out.do("GET", "/api/files/"+id+"/content", nil)
	want(t, "사외에서의 파일 열람", code, 403)

	// 관리 권한은 파일 권한을 만들지 않는다
	admin := e.login("admin", ipInternal)
	code, _ = admin.do("GET", "/api/files/"+id+"/content", nil)
	want(t, "시스템관리자의 파일 내용 열람", code, 403)

	// 공유 회수
	var detail struct{ Shares []struct{ ID string } }
	owner.get("/api/files/"+id, &detail)
	code, _ = owner.do("DELETE", "/api/files/"+id+"/shares/"+detail.Shares[0].ID, nil)
	want(t, "공유 회수", code, 204)
	code, _ = akim.do("GET", "/api/files/"+id+"/content", nil)
	want(t, "회수된 뒤의 열람", code, 403)
}

// ---- 두 번째 자물쇠: 사무실의 권한 판정이 틀려도 열쇠가 나오지 않는다 ----

func TestKMSRefusesOtherTenantEvenWithValidGrant(t *testing.T) {
	e := start(t)
	_, id, f := e.setup("알파설비 전용 자료")
	akim := e.login("akim", ipAlphaRBS)
	bpark := e.login("bpark", ipBetaRBS)
	v := f.Versions[0]

	// 사무실에 버그가 있어 베타 직원에게 알파 파일의 열람 허가서가 발급됐다고 가정한다.
	grant := func(session, tenant string) string {
		return seal.Sign(e.s.CorePriv, seal.KGrant, seal.Grant{Session: session, Action: "read", FileID: id, VersionID: v.ID,
			Tenant: tenant, SHA256: v.SHA256, Exp: time.Now().Add(time.Minute).Unix(), JTI: "t"})
	}
	render := func(g string) int {
		resp, err := httpx.Do(t.Context(), "POST", e.s.View+"/render", map[string]string{"X-Grant": g}, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	want(t, "대조군: 알파 직원의 정상 허가서", render(grant(akim.cookie, "alpha")), 200)
	want(t, "베타 직원 + 알파 파일 허가서", render(grant(bpark.cookie, "alpha")), 403)
	want(t, "베타 직원 + 협력사 구분을 베타로 속인 허가서", render(grant(bpark.cookie, "beta")), 403)

	// 사무실이 완전히 장악돼 가짜 신원까지 만들어도, 신원은 다른 열쇠로 서명되므로 통하지 않는다.
	fake := seal.Sign(e.s.CorePriv, seal.KSession, seal.Session{Sub: "akim", UType: "partner", Tenant: "alpha", Zone: "rbs", Exp: time.Now().Add(time.Minute).Unix()})
	want(t, "사무실 열쇠로 위조한 세션", render(grant(fake, "alpha")), 401)

	// 금고에 직접 요청해도 같다.
	resp, _ := httpx.Do(t.Context(), "GET", e.s.Vault+"/blobs/clean/"+v.ID, map[string]string{"X-Grant": grant(bpark.cookie, "alpha")}, nil)
	resp.Body.Close()
	want(t, "금고 직접 요청", resp.StatusCode, 403)

	// 저장된 파일은 암호문이다.
	raw, err := os.ReadFile(filepath.Join(e.dir, "vault", "clean", v.ID+".bin"))
	if err != nil || bytes.Contains(raw, []byte("알파설비")) {
		t.Fatal("금고의 파일은 암호화돼 있어야 함")
	}
}

// ---- 보안검사: 통과가 아니면 정상이 될 수 없다 ----

func TestScanRejectQuarantineAndFailClosed(t *testing.T) {
	e := start(t)
	owner, id, f := e.setup("이 문서는 국가핵심기술 공정 조건을 담고 있음")
	if f.Status != "REJECTED" || !strings.Contains(f.Versions[0].Reason, "금칙어") {
		t.Fatalf("금칙어 파일은 반려돼야 함: %+v", f)
	}
	akim := e.login("akim", ipAlphaRBS)
	code, _ := akim.do("GET", "/api/files/"+id+"/content", nil)
	want(t, "반려된 파일의 공유 대상 열람", code, 403)
	code, _ = owner.do("GET", "/api/files/"+id+"/content", nil)
	want(t, "반려된 파일의 소유자 열람", code, 403)

	// 격리 파일은 보안감사만 본다
	auditor := e.login("auditor", ipInternal)
	var q []struct {
		VersionID string `json:"version_id"`
	}
	want(t, "보안감사의 격리 목록", auditor.get("/api/quarantine", &q), 200)
	if len(q) != 1 {
		t.Fatalf("격리 목록 1건이어야 함: %d", len(q))
	}
	code, body := auditor.do("GET", "/api/quarantine/"+q[0].VersionID+"/content", nil)
	if code != 200 || !strings.Contains(string(body), "국가핵심기술") {
		t.Fatalf("보안감사는 격리 파일을 열 수 있어야 함: %d", code)
	}
	for _, who := range []string{"owner", "admin"} {
		c := e.login(who, ipInternal)
		code, _ = c.do("GET", "/api/quarantine/"+q[0].VersionID+"/content", nil)
		want(t, who+"의 격리 파일 열람", code, 403)
	}

	// 보안모듈이 응답하지 않으면 통과가 아니라 반려
	_, _, f2 := e.setup("SCAN-ERROR 를 일으키는 파일")
	if f2.Status != "REJECTED" || !strings.Contains(f2.Versions[0].Reason, "검사 불가") {
		t.Fatalf("검사 오류는 통과가 될 수 없음: %+v", f2)
	}

	// 금고는 검사실 도장 없이는 정상 칸으로 옮기지 않는다 (사무실 장악 가정)
	data := []byte("검사받지 않은 파일")
	sum := sha256hex(data)
	g := seal.Sign(e.s.CorePriv, seal.KGrant, seal.Grant{Session: owner.cookie, Action: "store", VersionID: "vforged01", Tenant: "alpha", SHA256: sum, Exp: time.Now().Add(time.Minute).Unix()})
	resp, _ := httpx.Do(t.Context(), "PUT", e.s.Vault+"/blobs/pending/vforged01", map[string]string{"X-Grant": g}, bytes.NewReader(data))
	resp.Body.Close()
	want(t, "검사 대기 칸 입고", resp.StatusCode, 201)
	pass := seal.ScanStamp{VersionID: "vforged01", SHA256: sum, Result: "pass", Purpose: "upload"}
	err := httpx.PostJSON(t.Context(), e.s.Vault+"/move", nil, map[string]string{"version_id": "vforged01", "stamp": seal.Sign(e.s.CorePriv, seal.KScan, pass)}, nil)
	if err == nil {
		t.Fatal("사무실 열쇠로 찍은 검사 도장으로 정상 칸에 들어가면 안 됨")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "vault", "clean", "vforged01.bin")); err == nil {
		t.Fatal("검사받지 않은 파일이 정상 칸에 있음")
	}
}

// ---- 세 번째 자물쇠: 반출구는 도장 세 개가 있어야만 열린다 ----

type exportIn struct {
	FileID       string   `json:"file_id"`
	Recipients   []string `json:"recipients"`
	Reason       string   `json:"reason"`
	ExpiresAt    string   `json:"expires_at"`
	MaxDownloads int      `json:"max_downloads"`
	Approver     string   `json:"approver"`
}

func (e *env) request(owner *client, x exportIn) string {
	e.t.Helper()
	code, b := owner.do("POST", "/api/exports", x)
	if code != 201 {
		e.t.Fatalf("반출 신청 실패 %d %s", code, b)
	}
	var out struct{ ID string }
	_ = json.Unmarshal(b, &out)
	if st := e.waitExport(owner, "requested", out.ID, "SCANNING"); st != "PENDING_APPROVAL" {
		e.t.Fatalf("검사 통과 후 결재 대기여야 함: %s", st)
	}
	return out.ID
}

func TestExportNeedsThreeStamps(t *testing.T) {
	e := start(t)
	owner, id, f := e.setup("반출 대상 설비 매뉴얼")
	boss := e.login("boss", ipInternal)
	x := exportIn{FileID: id, Recipients: []string{"akim"}, Reason: "설비 점검 협의", ExpiresAt: in(48 * time.Hour), MaxDownloads: 2, Approver: "boss"}

	self := x
	self.Approver = "owner"
	code, _ := owner.do("POST", "/api/exports", self)
	want(t, "본인을 결재자로 지정", code, 400)
	wrong := x
	wrong.Recipients = []string{"bpark"}
	code, _ = owner.do("POST", "/api/exports", wrong)
	want(t, "다른 협력사 직원을 수신자로 지정", code, 400)
	long := x
	long.ExpiresAt = in(24 * 365 * time.Hour)
	code, _ = owner.do("POST", "/api/exports", long)
	want(t, "최대값을 넘는 유효기간", code, 400)

	ex := e.request(owner, x)
	akimOut, _ := e.loginAs("akim", ipOutside, true)
	code, _ = akimOut.download(ex)
	want(t, "결재 전 다운로드", code, 403)
	code, _ = owner.do("POST", "/api/exports/"+ex+"/decision", map[string]any{"approve": true})
	want(t, "신청자 본인의 결재", code, 403)
	code, b := boss.do("POST", "/api/exports/"+ex+"/decision", map[string]any{"approve": true, "comment": "승인"})
	if code != 200 || !strings.Contains(string(b), "RELEASED") {
		t.Fatalf("결재 승인 후 반출됨이어야 함: %d %s", code, b)
	}

	// 지정 수신자가 사외에서 받는다. 받은 파일은 DRM 이 걸린 반출본이다.
	code, body := akimOut.download(ex)
	want(t, "수신자의 다운로드", code, 200)
	if !bytes.HasPrefix(body, []byte("NASCA-MOCK\n")) || !bytes.Contains(body, []byte("반출 대상 설비 매뉴얼")) {
		t.Fatalf("DRM 이 적용된 반출본이어야 함: %q", body)
	}
	aleeOut, _ := e.loginAs("alee", ipOutside, true)
	code, _ = aleeOut.download(ex)
	want(t, "같은 협력사의 비수신자", code, 403)
	bparkOut, _ := e.loginAs("bpark", ipOutside, true)
	code, _ = bparkOut.download(ex)
	want(t, "다른 협력사", code, 403)
	code, _ = akimOut.download(ex)
	want(t, "두 번째 다운로드", code, 200)
	code, _ = akimOut.download(ex)
	want(t, "횟수 초과 다운로드", code, 403)

	// 회수
	ex2 := e.request(owner, x)
	boss.do("POST", "/api/exports/"+ex2+"/decision", map[string]any{"approve": true})
	code, _ = owner.do("POST", "/api/exports/"+ex2+"/revoke", nil)
	want(t, "신청자의 회수", code, 204)
	code, _ = akimOut.download(ex2)
	want(t, "회수된 뒤 다운로드", code, 403)

	// 결재 반려
	ex3 := e.request(owner, x)
	boss.do("POST", "/api/exports/"+ex3+"/decision", map[string]any{"approve": false, "comment": "사유 불충분"})
	code, _ = akimOut.download(ex3)
	want(t, "반려된 건 다운로드", code, 403)

	// --- 사무실이 장악됐다고 가정: 결재 없이 반출을 시도한다 ---
	ex4 := e.request(owner, x)
	v := f.Versions[0]
	now := time.Now().Unix()
	scan := seal.Sign(e.s.CorePriv, seal.KScan, seal.ScanStamp{VersionID: v.ID, SHA256: v.SHA256, Result: "pass", Purpose: "export", ExportID: ex4, At: now})
	forgedApproval := seal.Sign(e.s.CorePriv, seal.KApproval, seal.ApprovalStamp{ExportID: ex4, VersionID: v.ID, SHA256: v.SHA256, Tenant: "alpha",
		Requester: "owner", Approver: "boss", Recipients: []string{"akim"}, ExpiresAt: now + 3600, MaxDownloads: 5, At: now})
	g := seal.Sign(e.s.CorePriv, seal.KGrant, seal.Grant{Session: owner.cookie, Action: "drm", FileID: id, VersionID: v.ID, Tenant: "alpha",
		SHA256: v.SHA256, ExportID: ex4, Exp: now + 60})
	err := httpx.PostJSON(t.Context(), e.s.DRM+"/protect", nil, map[string]string{"grant": g, "scan": scan, "approval": forgedApproval}, nil)
	if err == nil {
		t.Fatal("위조한 결재 도장으로 잠금 처리가 되면 안 됨")
	}
	// 이미 반출된 건(ex)의 반출본을, 위조 도장으로 비수신자가 꺼내려 한다.
	forged := seal.Sign(e.s.CorePriv, seal.KApproval, seal.ApprovalStamp{ExportID: ex, VersionID: v.ID, SHA256: v.SHA256, Tenant: "alpha",
		Requester: "owner", Approver: "boss", Recipients: []string{"alee"}, ExpiresAt: now + 3600, MaxDownloads: 5, At: now})
	resp, _ := httpx.Do(t.Context(), "GET", e.s.Vault+"/outbox/"+ex, map[string]string{
		"X-Session": aleeOut.cookie, "X-Scan-Stamp": scan, "X-Approval-Stamp": forged, "X-DRM-Stamp": "drm.x.y"}, nil)
	resp.Body.Close()
	want(t, "위조 도장으로 금고의 반출본 요청", resp.StatusCode, 403)

	// 결재 시스템은 본인 결재를 직접 막는다 (사무실이 결재 요청서를 조작해도)
	req := seal.Sign(e.s.CorePriv, seal.KExportReq, seal.ExportReq{ExportID: ex4, VersionID: v.ID, SHA256: v.SHA256, Tenant: "alpha",
		Requester: "boss", Approver: "boss", Recipients: []string{"akim"}, ExpiresAt: now + 3600, MaxDownloads: 1, Exp: now + 60})
	err = httpx.PostJSON(t.Context(), e.s.Approval+"/decide", nil, map[string]any{"session": boss.cookie, "request": req, "approve": true}, nil)
	if err == nil {
		t.Fatal("결재 시스템이 본인 결재를 허용함")
	}
}

// ---- 이력: 지울 수도 고칠 수도 없다 ----

func TestAuditChainDetectsTampering(t *testing.T) {
	e := start(t)
	owner, id, _ := e.setup("이력 시험용 파일")
	akim := e.login("akim", ipAlphaRBS)
	akim.do("GET", "/api/files/"+id+"/content", nil)
	e.login("bpark", ipBetaRBS).do("GET", "/api/files/"+id+"/content", nil)

	want(t, "일반 임직원의 이력 조회", owner.get("/api/audit", nil), 403)
	auditor := e.login("auditor", ipInternal)
	var evs []struct{ Actor, Action, Result, Src string }
	want(t, "보안감사의 이력 조회", auditor.get("/api/audit?limit=1000", &evs), 200)
	seen := map[string]bool{}
	for _, ev := range evs {
		seen[ev.Actor+"/"+ev.Action+"/"+ev.Result] = true
	}
	for _, k := range []string{"owner/업로드/성공", "owner/보안검사/성공", "akim/웹 열람/성공", "akim/금고 출고/성공", "bpark/웹 열람/차단", "akim/로그인/성공"} {
		if !seen[k] {
			t.Fatalf("이력에 %q 가 없음", k)
		}
	}
	var v struct {
		OK    bool
		Error string
	}
	auditor.get("/api/audit/verify", &v)
	if !v.OK {
		t.Fatalf("정상 이력의 검증이 실패함: %s", v.Error)
	}
	// 누군가 이력 파일을 직접 고친다
	path := filepath.Join(e.dir, "audit", "audit.jsonl")
	raw, _ := os.ReadFile(path)
	tampered := bytes.Replace(raw, []byte(`"actor":"bpark"`), []byte(`"actor":"nobody"`), 1)
	if bytes.Equal(raw, tampered) {
		t.Fatal("시험 준비 오류: 바꿀 기록이 없음")
	}
	_ = os.WriteFile(path, tampered, 0o600)
	auditor.get("/api/audit/verify", &v)
	if v.OK {
		t.Fatal("고쳐진 이력을 검증이 잡아내지 못함")
	}
	// 건물 밖 사본은 원본 그대로 남아 있다
	worm, _ := os.ReadFile(filepath.Join(e.dir, "worm", "audit.jsonl"))
	if !bytes.Equal(worm, raw) {
		t.Fatal("사본이 원본과 달라짐")
	}
}

// ---- 로비: 접속 위치와 로그인 ----

func TestPortalAccessControl(t *testing.T) {
	e := start(t)
	_, code := e.loginAs("owner", ipOutside, false)
	want(t, "등록되지 않은 위치에서의 로그인", code, 403)
	_, code = e.loginAs("owner", ipAlphaRBS, false)
	want(t, "임직원이 협력사 지정 장소에서 로그인", code, 403)
	_, code = e.loginAs("akim", ipBetaRBS, false)
	want(t, "협력사가 다른 협력사 지정 장소에서 로그인", code, 403)
	_, code = e.loginAs("owner", ipOutside, true)
	want(t, "임직원이 사외 수신용 주소로 로그인", code, 403)

	post := func(ip string, body map[string]string) int {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", e.s.Portal+"/login", bytes.NewReader(b))
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	want(t, "협력사의 추가 인증(OTP) 누락", post(ipAlphaRBS, map[string]string{"id": "alee", "password": password}), 401)
	for i := 0; i < 5; i++ {
		want(t, "틀린 비밀번호", post(ipInternal, map[string]string{"id": "boss", "password": "wrong"}), 401)
	}
	want(t, "연속 실패 후 잠금", post(ipInternal, map[string]string{"id": "boss", "password": password}), 429)

	owner := e.login("owner", ipInternal)
	want(t, "정상 세션", owner.get("/api/me", nil), 200)
	stolen := &client{e: e, ip: "10.9.9.9", cookie: owner.cookie}
	want(t, "다른 IP 에서 훔친 세션 사용", stolen.get("/api/me", nil), 401)
	req, _ := http.NewRequest("POST", e.s.Portal+"/api/spaces", strings.NewReader(`{"name":"x","partner_id":"alpha"}`))
	req.Header.Set("X-Forwarded-For", ipInternal)
	req.AddCookie(&http.Cookie{Name: gate.SessionCookie, Value: owner.cookie})
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	want(t, "다른 사이트가 몰래 보낸 요청(CSRF)", resp.StatusCode, 403)

	// 사용자가 신원 헤더를 직접 넣어도 로비가 버린다
	req, _ = http.NewRequest("GET", e.s.Portal+"/api/me", nil)
	req.Header.Set("X-Forwarded-For", ipInternal)
	req.Header.Set("X-Session", owner.cookie)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	want(t, "쿠키 없이 신원 헤더만 넣은 요청", resp.StatusCode, 401)
}

// ---- 편집(새 버전)과 삭제 ----

func TestNewVersionAndDelete(t *testing.T) {
	e := start(t)
	owner, id, f := e.setup("버전 1", "view", "edit")
	akim := e.login("akim", ipAlphaRBS)
	v1 := f.Current

	code, _ := akim.upload("/api/files/"+id+"/versions", nil, "설비로그.txt", "버전 2 (협력사 편집)")
	want(t, "편집 권한자의 새 버전 저장", code, 201)
	f = e.waitFile(owner, id, 2)
	if f.Current == v1 || len(f.Versions) != 2 {
		t.Fatalf("검사 통과한 새 버전이 현재 버전이 돼야 함: %+v", f)
	}
	_, body := akim.do("GET", "/api/files/"+id+"/content", nil)
	if string(body) != "버전 2 (협력사 편집)" {
		t.Fatalf("현재 버전 내용이 아님: %q", body)
	}
	v2 := f.Current

	// 검사에 걸린 새 버전은 격리되고 직전 버전이 유지된다
	akim.upload("/api/files/"+id+"/versions", nil, "설비로그.txt", "버전 3 TOP-SECRET")
	f = e.waitFile(owner, id, 3)
	if f.Current != v2 || f.Status != "ACTIVE" || f.Versions[2].Status != "REJECTED" {
		t.Fatalf("반려된 버전은 현재 버전이 될 수 없음: %+v", f)
	}

	bpark := e.login("bpark", ipBetaRBS)
	code, _ = bpark.upload("/api/files/"+id+"/versions", nil, "x.txt", "침입")
	want(t, "권한 없는 사용자의 새 버전 저장", code, 403)

	// 삭제: 화면에서 사라지고 공유가 회수되며, 원본은 격리 보관된다
	code, _ = akim.do("DELETE", "/api/files/"+id, nil)
	want(t, "협력사의 삭제", code, 403)
	code, _ = owner.do("DELETE", "/api/files/"+id, nil)
	want(t, "소유자의 삭제", code, 204)
	code, _ = akim.do("GET", "/api/files/"+id+"/content", nil)
	want(t, "삭제된 파일 열람", code, 403)
	var q []struct {
		VersionID string `json:"version_id"`
		Reason    string
	}
	e.login("auditor", ipInternal).get("/api/quarantine", &q)
	if len(q) != 3 {
		t.Fatalf("세 버전 모두 격리 보관돼야 함: %d", len(q))
	}
	for _, name := range []string{v1, v2} {
		if _, err := os.Stat(filepath.Join(e.dir, "vault", "quarantine", name+".bin")); err != nil {
			t.Fatalf("삭제된 버전 %s 이 격리 칸에 없음", name)
		}
	}
}
