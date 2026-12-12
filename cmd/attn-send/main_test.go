package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/sig"
)

var secret = strings.Repeat("k", 32)

type server struct {
	*httptest.Server
	hits   atomic.Int32
	bodies []map[string]any
	codes  []int
	paths  []string
}

func newServer(t *testing.T, codes ...int) *server {
	s := &server{codes: codes}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(s.hits.Add(1)) - 1
		body, _ := io.ReadAll(r.Body)
		if err := sig.Verify(r.Header, []byte(secret), body, time.Now()); err != nil {
			t.Errorf("bad signature: %v", err)
		}
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		s.bodies = append(s.bodies, m)
		s.paths = append(s.paths, r.URL.Path)
		code := 200
		if n < len(s.codes) {
			code = s.codes[n]
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(s.Close)
	return s
}

func run(t *testing.T, srv *server, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	t.Setenv("ATTN_URL", srv.URL)
	t.Setenv("ATTN_SECRET", secret)
	code := realMain(append(args, "--retry-for", "5s", "--min-wait", "1ms"), strings.NewReader(""), &out)
	return code, out.String()
}

func TestAlertIsSignedAndShaped(t *testing.T) {
	srv := newServer(t)
	code, out := run(t, srv, "alert", "--name", "vps-backup.service", "--severity", "urgent", "--summary", "vps-backup failed")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	b := srv.bodies[0]
	if srv.paths[0] != "/in/vps" || b["type"] != "alert" || b["name"] != "vps-backup.service" || b["severity"] != "urgent" || b["id"] == "" {
		t.Fatalf("body %v", b)
	}
	if strings.Contains(out, secret) {
		t.Fatal("output contains the secret")
	}
}

func TestRetriesKeepTheSameIDAndConflictCountsAsDelivered(t *testing.T) {
	srv := newServer(t, 503, 502, 409)
	code, out := run(t, srv, "heartbeat", "--name", "vps-backup")
	if code != 0 || srv.hits.Load() != 3 {
		t.Fatalf("exit %d after %d tries: %s", code, srv.hits.Load(), out)
	}
	if srv.bodies[0]["id"] != srv.bodies[2]["id"] {
		t.Fatal("retry changed the idempotency key")
	}
}

func TestClientErrorsDoNotRetry(t *testing.T) {
	srv := newServer(t, 400)
	if code, _ := run(t, srv, "alert", "--name", "x"); code != 2 || srv.hits.Load() != 1 {
		t.Fatalf("exit %d after %d tries", code, srv.hits.Load())
	}
}

func TestDiskLevels(t *testing.T) {
	cases := []struct {
		used     float64
		wantType string
		wantSev  string
	}{{50, "resolve", ""}, {86, "alert", "attention"}, {97, "alert", "urgent"}}
	for _, c := range cases {
		ty, sev := diskLevel(c.used, 85, 95)
		if ty != c.wantType || sev != c.wantSev {
			t.Errorf("%v%%: %s %s", c.used, ty, sev)
		}
	}
}

func TestSecretFromFile(t *testing.T) {
	srv := newServer(t)
	f := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(f, []byte(secret+"\n"), 0o600)
	t.Setenv("ATTN_URL", srv.URL)
	t.Setenv("ATTN_SECRET", "")
	var out bytes.Buffer
	if code := realMain([]string{"heartbeat", "--name", "x", "--secret-file", f}, strings.NewReader(""), &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}

func TestWebhookSender(t *testing.T) {
	srv := newServer(t)
	code, out := run(t, srv, "webhook", "--sender", "ci", "--title", "Build broke", "--severity", "attention")
	if code != 0 || srv.paths[0] != "/in/webhook/ci" || srv.bodies[0]["title"] != "Build broke" {
		t.Fatalf("exit %d %v %s", code, srv.bodies, out)
	}
}

func TestSignalRelayMapsEnvelopes(t *testing.T) {
	srv := newServer(t)
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","method":"receive","params":{"envelope":{"source":"+12025550123","sourceName":"Casey","sourceUuid":"u-1","timestamp":1700000000000,"dataMessage":{"message":"Line one\nline two"}}}}`,
		`{"jsonrpc":"2.0","method":"receive","params":{"envelope":{"sourceUuid":"u-2","timestamp":1700000000001,"typingMessage":{}}}}`,
		`{"jsonrpc":"2.0","method":"receive","params":{"envelope":{"sourceName":"Jordan","sourceUuid":"u-3","timestamp":1700000000002,"dataMessage":{"message":"hi all","groupInfo":{"groupId":"g-1"}}}}}`,
		`not json`,
	}, "\n")
	t.Setenv("ATTN_URL", srv.URL)
	t.Setenv("ATTN_SECRET", secret)
	var out bytes.Buffer
	if code := realMain([]string{"relay-signal", "--retry-for", "5s", "--min-wait", "1ms"}, strings.NewReader(in), &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if len(srv.bodies) != 2 {
		t.Fatalf("posted %d messages", len(srv.bodies))
	}
	a, b := srv.bodies[0], srv.bodies[1]
	if srv.paths[0] != "/in/signal" || a["id"] != "u-1:1700000000000" || a["text"] != "Line one" || a["from"] != "Casey" || a["thread"] != "u-1" {
		t.Fatalf("dm %v", a)
	}
	if b["group"] != "g-1" || b["thread"] != "g-1" {
		t.Fatalf("group %v", b)
	}
	if strings.Contains(out.String(), "Line one") {
		t.Fatal("relay output carries message text")
	}
}

// A disk that fills, recovers and fills again within one hour raises twice;
// repeated runs at one level reuse one delivery id.
func TestDiskTransitionsGetFreshIDs(t *testing.T) {
	state := filepath.Join(t.TempDir(), "disk.state")
	ids := []string{}
	for _, lvl := range []string{"alert/urgent", "alert/urgent", "resolve/", "alert/urgent"} {
		id, err := transitionID(state, "/", lvl)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if ids[0] != ids[1] {
		t.Error("same level got a new id")
	}
	if ids[1] == ids[2] || ids[2] == ids[3] || ids[0] == ids[3] {
		t.Errorf("transition reused an id: %v", ids)
	}
}

// Concurrent runs for different paths must not drop each other's state.
func TestDiskStateSurvivesConcurrentWriters(t *testing.T) {
	state := filepath.Join(t.TempDir(), "disk.state")
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := transitionID(state, fmt.Sprintf("/p%d", i), "alert/urgent"); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	b, _ := os.ReadFile(state)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if len(m) != 20 {
		t.Fatalf("state holds %d of 20 paths", len(m))
	}
}

func TestURLFromEnvFile(t *testing.T) {
	srv := newServer(t)
	envFile := filepath.Join(t.TempDir(), "send.env")
	_ = os.WriteFile(envFile, []byte("# comment\nATTN_URL="+srv.URL+"\n"), 0o644)
	t.Setenv("ATTN_URL", "")
	t.Setenv("ATTN_SECRET", secret)
	var out bytes.Buffer
	if code := realMain([]string{"heartbeat", "--name", "x", "--env-file", envFile, "--retry-for", "5s"}, strings.NewReader(""), &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if srv.hits.Load() != 1 {
		t.Fatal("ATTN_URL from the env file was not used")
	}
}
