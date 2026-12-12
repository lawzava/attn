package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/sig"
)

func TestAppCommand(t *testing.T) {
	var first string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]string
		if sig.Verify(r.Header, []byte(secret), b, time.Now()) != nil || r.URL.Path != "/in/app/ci" || json.Unmarshal(b, &m) != nil || m["group"] != "build" {
			t.Errorf("bad app request %s %s", r.URL.Path, b)
		}
		switch m["op"] {
		case "open":
			if m["id"] == "" || m["title"] != "build failed" || m["severity"] != "urgent" || m["expires_at"] == "" || m["link"] != "https://example.org" {
				t.Errorf("open %s", b)
			}
			if first == "" {
				first = string(b)
				w.WriteHeader(503)
				return
			}
			if first != string(b) {
				t.Error("retry changed body")
			}
			w.WriteHeader(409)
			fmt.Fprint(w, `{"status":"duplicate"}`)
		case "status":
			if len(m) != 2 {
				t.Errorf("status %s", b)
			}
			fmt.Fprint(w, `{"state":"active"}`)
		case "resolve":
			if len(m) != 3 || m["id"] != "done" {
				t.Errorf("resolve %s", b)
			}
			fmt.Fprint(w, `{"status":"ok"}`)
		default:
			t.Errorf("unexpected op %s", b)
		}
	}))
	defer srv.Close()
	s := &server{Server: srv}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"open", "--title", "build failed", "--severity", "urgent", "--until", "1h", "--link", "https://example.org"}, `{"status":"duplicate"}`},
		{[]string{"status", "--env-file", "unused", "--secret-file", "unused"}, `{"state":"active"}`},
		{[]string{"resolve", "--id", "done"}, `{"status":"ok"}`},
	} {
		args := append([]string{"app", "--sender", "ci", "--group", "build", "--op"}, tc.args...)
		if code, out := run(t, s, args...); code != 0 || strings.TrimSpace(out) != tc.want {
			t.Fatalf("exit %d %s", code, out)
		}
	}
}

func TestAppCommandRefusal(t *testing.T) {
	s := newServer(t, 404)
	for _, args := range [][]string{
		{"--sender", "ci", "--op", "status"},
		{"--sender", "ci", "--op", "open"},
		{"--sender", "../vps", "--op", "status"},
		{"--sender", "ci", "--op", "status", "--title", "extra"},
		{"--sender", "ci", "--op", "status", "--ref", "mail:a@b"},
		{"--sender", "ci", "--op", "status", "--id="},
		{"--sender", "ci", "--op", "resolve", "--title="},
		{"--sender", "ci", "--op", "open", "--title", "build", "--summary", "ignored"},
		{"--sender", "ci", "--op", "open", "--title", "build", "--name", "unit"},
		{"--sender", "ci", "--op", "status", "--path", "/"},
		{"--sender", "ci", "--op", "resolve", "--warn", "85"},
		{"--sender", "ci", "--op", "status", "--crit", "95"},
		{"--sender", "ci", "--op", "status", "--state-file", "unused"},
		{"--sender", "ci", "--op", "resolve", "--state="},
	} {
		if code, out := run(t, s, append([]string{"app", "--group", "build"}, args...)...); code != 2 || strings.Contains(out, secret) {
			t.Fatalf("exit %d %s", code, out)
		}
	}
	if s.hits.Load() != 1 {
		t.Fatalf("got %d requests", s.hits.Load())
	}
}
