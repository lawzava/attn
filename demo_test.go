package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/seal"
	"github.com/lawzava/attn/internal/sig"
	"github.com/lawzava/attn/internal/store"
)

func TestDemoHelp(t *testing.T) {
	if !strings.Contains(usage, "server demo") {
		t.Fatal("demo missing from usage")
	}
}

type demoOutput struct {
	strings.Builder
	cancel context.CancelFunc
}

func (o *demoOutput) Write(b []byte) (int, error) {
	o.cancel()
	return o.Builder.Write(b)
}

func TestDemoDisposable(t *testing.T) {
	prod, temp := t.TempDir(), t.TempDir()
	t.Setenv("ATTN_DATA_DIR", prod)
	t.Setenv("ATTN_MASTER_KEY", "invalid")
	t.Setenv("ATTN_ORIGIN", "https://prod.invalid")
	t.Setenv("TMPDIR", temp)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	out := demoOutput{cancel: cancel}
	if err := runDemo(ctx, &out); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != context.Canceled {
		t.Fatal("demo did not stop on cancellation")
	}
	for _, s := range []string{"http://localhost:", "/enroll", "One-time code", "ATTN_SECRET=", "--sender demo", "--group backup"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("missing %q", s)
		}
	}
	for _, dir := range []string{prod, temp} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Errorf("expected empty directory: %v, %v", entries, err)
		}
	}
}

func TestDemoInbox(t *testing.T) {
	const host = "localhost:34567"
	const origin = "http://" + host
	key, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := seal.New(key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "demo.db"), sealer)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	secret := []byte(strings.Repeat("x", 32))
	h, err := demoHandler(t.Context(), st, sealer, host, secret)
	if err != nil {
		t.Fatal(err)
	}
	code, err := st.CreateToken(t.Context(), "demo", store.ScopeEnroll, time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	begin := httptest.NewRequest("POST", origin+"/auth/enroll/begin", strings.NewReader(`{"code":"`+code+`"}`))
	begin.Header.Set("Origin", origin)
	options := httptest.NewRecorder()
	h.ServeHTTP(options, begin)
	if options.Code != 200 || !strings.Contains(options.Body.String(), `"id":"localhost"`) {
		t.Fatalf("localhost enrollment unavailable: %d", options.Code)
	}
	session, err := st.CreateToken(t.Context(), "owner", store.ScopeSession, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		if !strings.HasPrefix(path, "/in/") {
			r.AddCookie(&http.Cookie{Name: "__Host-attn", Value: session})
			r.Header.Set("Origin", origin)
		}
		if body != "" {
			sig.Sign(r.Header, secret, []byte(body), time.Now())
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d, want %d", method, path, w.Code, want)
		}
		return w.Body.String()
	}
	for _, path := range []string{"/", "/sources", "/sharing", "/enroll"} {
		r := httptest.NewRequest("GET", origin+path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if path != "/enroll" && w.Code != 401 || path == "/enroll" && w.Code != 200 {
			t.Errorf("anonymous %s: %d", path, w.Code)
		}
		r.Host = "other.localhost:34567"
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Errorf("wrong host %s: %d", path, w.Code)
		}
	}
	for _, path := range []string{"/sharing", "/sources"} {
		body := request("GET", path, "", 200)
		if !strings.Contains(body, "demo") || strings.Contains(body, "<input") {
			t.Errorf("not read-only: %s", path)
		}
	}
	for _, path := range []string{"/sources/new", "/sources/edit", "/busy/abc", "/oauth/start"} {
		request("GET", path, "", 403)
	}
	for _, path := range []string{"/sources/creds", "/sharing/create", "/in/app/other", "/in/vps", "/items/1/share"} {
		request("POST", path, "", 403)
	}
	for path, marker := range map[string]string{"/": "priority urgent", "/?view=parked": "Waiting for new activity", "/?view=resolved": "Boarding passes"} {
		body := request("GET", path, "", 200)
		if !strings.Contains(body, "Local sample inbox") || strings.Contains(body, "/share\"") || strings.Contains(body, "/unshare\"") || strings.Contains(body, "household feed includes") {
			t.Errorf("missing sample marker or sharing enabled on %s", path)
		}
		if !strings.Contains(body, marker) {
			t.Errorf("missing %s on %s", marker, path)
		}
	}
	if body := request("GET", "/", "", 200); !strings.Contains(body, "may infer you chose Done") {
		t.Error("app closure disclosure missing")
	}
	r := httptest.NewRequest("POST", origin+"/items/1/ack", nil)
	r.AddCookie(&http.Cookie{Name: "__Host-attn", Value: session})
	r.Header.Set("Origin", "http://localhost:34568")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Errorf("cross-origin action: %d", w.Code)
	}
	request("POST", "/items/1/ack", "", 303)
	if !strings.Contains(request("GET", "/?view=parked", "", 200), "Nightly backup") {
		t.Fatal("backup missing from Later")
	}
	const app = "/in/app/demo"
	const status = `{"op":"status","group":"backup"}`
	request("POST", app, "", 401)
	if !strings.Contains(request("POST", app, status, 200), `"active"`) {
		t.Fatal("backup not active")
	}
	request("POST", app, `{"op":"resolve","group":"backup","id":"fixed"}`, 200)
	if !strings.Contains(request("POST", app, status, 200), `"resolved"`) {
		t.Fatal("backup not resolved")
	}
	request("POST", app, `{"op":"open","id":"late","group":"backup","title":"Late delivery","expires_at":"2020-01-01T00:00:00Z"}`, 200)
	if !strings.Contains(request("POST", app, status, 200), `"resolved"`) {
		t.Fatal("demo kept an expired app alert active")
	}
}
