// Package httpx 는 서비스들이 공통으로 쓰는 HTTP 도우미다.
package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

var client = &http.Client{Timeout: 120 * time.Second}

func JSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func Fail(w http.ResponseWriter, code int, msg string) {
	JSON(w, code, map[string]string{"error": msg})
}

// Do 는 요청을 보내고 응답을 그대로 돌려준다. 호출자가 Body 를 닫는다.
func Do(ctx context.Context, method, url string, hdr map[string]string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return client.Do(req)
}

// StatusError 는 상대 서비스가 거부했을 때의 상태 코드와 사유다.
type StatusError struct {
	Code int
	Msg  string
}

func (e *StatusError) Error() string { return fmt.Sprintf("%d: %s", e.Code, e.Msg) }

// Check 는 2xx 가 아니면 본문의 error 메시지를 담은 StatusError 를 돌려준다.
func Check(resp *http.Response) error {
	if resp.StatusCode < 300 {
		return nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(b, &e) != nil || e.Error == "" {
		e.Error = strings.TrimSpace(string(b))
	}
	return &StatusError{resp.StatusCode, e.Error}
}

// PostJSON 은 in 을 JSON 으로 보내고 out 에 응답을 받는다.
func PostJSON(ctx context.Context, url string, hdr map[string]string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	h := map[string]string{"Content-Type": "application/json"}
	for k, v := range hdr {
		h[k] = v
	}
	resp, err := Do(ctx, "POST", url, h, bytes.NewReader(b))
	if err != nil {
		return err
	}
	if err := Check(resp); err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// ReadJSON 은 요청 본문(최대 1MB)을 v 로 읽는다.
func ReadJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v); err != nil {
		Fail(w, 400, "요청 형식 오류")
		return false
	}
	return true
}

// ClientIP 는 접속 IP 를 구한다. trustProxy 는 앞단 인그레스가 X-Forwarded-For 를
// 덮어쓰도록 설정된 경우에만 켠다.
func ClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
