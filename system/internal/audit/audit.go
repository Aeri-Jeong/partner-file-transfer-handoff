// Package audit 는 CCTV 다. 추가만 가능한 이력 저장소와 그 클라이언트.
//
// 각 기록은 직전 기록의 해시를 품는다(해시 체인). 중간의 한 줄이라도 고치거나
// 지우면 그 뒤의 모든 해시가 맞지 않게 된다. 수정·삭제 API 는 존재하지 않는다.
package audit

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"pft/internal/httpx"
	"pft/internal/seal"
)

type Event struct {
	Seq    int64  `json:"seq"`
	TS     string `json:"ts"`
	Src    string `json:"src"` // 기록한 서비스
	Actor  string `json:"actor"`
	UType  string `json:"utype"`
	IP     string `json:"ip"`
	Zone   string `json:"zone"`
	Action string `json:"action"`
	Target string `json:"target"`
	Result string `json:"result"` // 성공 | 실패 | 차단
	Detail string `json:"detail"`
	Prev   string `json:"prev"`
	Hash   string `json:"hash"`
}

func hashOf(e Event) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ---- 클라이언트 ----

type Client struct {
	URL string
	Src string
}

// Log 는 이력을 남긴다. 실패하면 오류를 돌려주며, 파일 내용을 내보내는 경로는
// 이 오류가 나면 내보내기를 중단해야 한다(기록 없이는 반출 없음).
func (c *Client) Log(ctx context.Context, e Event) error {
	if c == nil || c.URL == "" {
		return errors.New("이력 저장소 미설정")
	}
	e.Src = c.Src
	return httpx.PostJSON(ctx, c.URL+"/events", nil, e, nil)
}

// By 는 세션에서 행위자 항목을 채운 이력을 만든다.
func By(s seal.Session, action, target, result, detail string) Event {
	return Event{Actor: s.Sub, UType: s.UType, IP: s.IP, Zone: s.Zone, Action: action, Target: target, Result: result, Detail: detail}
}

// ---- 서버 ----

type Server struct {
	mu     sync.Mutex
	path   string
	f      *os.File
	worm   *os.File // 클러스터 밖 변경 불가 저장소로 나가는 사본
	events []Event
	last   string
}

// Open 은 이력 파일을 열고 기존 체인을 검증한다. 체인이 깨져 있으면 시작하지 않는다.
func Open(dir, wormDir string) (*Server, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Server{path: filepath.Join(dir, "audit.jsonl")}
	evs, err := readChain(s.path)
	if err != nil {
		return nil, err
	}
	s.events = evs
	if n := len(evs); n > 0 {
		s.last = evs[n-1].Hash
	}
	if s.f, err = os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err != nil {
		return nil, err
	}
	if wormDir != "" {
		if err := os.MkdirAll(wormDir, 0o700); err != nil {
			return nil, err
		}
		if s.worm, err = os.OpenFile(filepath.Join(wormDir, "audit.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func readChain(path string) ([]Event, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Event
	prev := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("이력 %d번째 줄 형식 오류", len(out)+1)
		}
		if e.Seq != int64(len(out)+1) || e.Prev != prev || e.Hash != hashOf(e) {
			return nil, fmt.Errorf("이력 %d번에서 해시 체인이 끊어짐(위변조 의심)", len(out)+1)
		}
		prev = e.Hash
		out = append(out, e)
	}
	return out, sc.Err()
}

func (s *Server) append(e Event) (Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.Seq = int64(len(s.events) + 1)
	e.TS = time.Now().UTC().Format(time.RFC3339)
	e.Prev = s.last
	e.Hash = hashOf(e)
	line, _ := json.Marshal(e)
	line = append(line, '\n')
	if _, err := s.f.Write(line); err != nil {
		return e, err
	}
	if err := s.f.Sync(); err != nil {
		return e, err
	}
	if s.worm != nil {
		if _, err := s.worm.Write(line); err != nil {
			return e, err
		}
		if err := s.worm.Sync(); err != nil {
			return e, err
		}
	}
	s.events = append(s.events, e)
	s.last = e.Hash
	// 표준 출력에도 최신 해시를 남겨, 클러스터 로그 수집기가 별도 경로로 가져가게 한다.
	log.Printf("audit seq=%d hash=%s action=%s actor=%s result=%s", e.Seq, e.Hash, e.Action, e.Actor, e.Result)
	return e, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /events", func(w http.ResponseWriter, r *http.Request) {
		var e Event
		if !httpx.ReadJSON(w, r, &e) {
			return
		}
		if e.Action == "" || e.Src == "" {
			httpx.Fail(w, 400, "행위와 출처는 필수")
			return
		}
		out, err := s.append(e)
		if err != nil {
			httpx.Fail(w, 500, "이력 기록 실패")
			return
		}
		httpx.JSON(w, 201, map[string]any{"seq": out.Seq, "hash": out.Hash})
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 200
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		out := []Event{}
		for i := len(s.events) - 1; i >= 0 && len(out) < limit; i-- {
			e := s.events[i]
			if (q.Get("actor") == "" || q.Get("actor") == e.Actor) &&
				(q.Get("action") == "" || q.Get("action") == e.Action) &&
				(q.Get("target") == "" || q.Get("target") == e.Target) &&
				(q.Get("result") == "" || q.Get("result") == e.Result) {
				out = append(out, e)
			}
		}
		httpx.JSON(w, 200, out)
	})
	mux.HandleFunc("GET /verify", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		evs, err := readChain(s.path)
		switch {
		case err != nil:
			httpx.JSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		case len(evs) != len(s.events):
			httpx.JSON(w, 200, map[string]any{"ok": false, "error": "기록 건수가 줄어듦(삭제 의심)"})
		default:
			httpx.JSON(w, 200, map[string]any{"ok": true, "count": len(evs), "last_hash": s.last})
		}
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	return mux
}
