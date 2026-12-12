package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/ref"
	"github.com/lawzava/attn/internal/refcheck"
	"github.com/lawzava/attn/internal/store"
)

func TestGitHubSourceDisabledDefaultAndReferenceStatus(t *testing.T) {
	cfg := testConfig(t)
	st, err := store.Open(dbPath(cfg), cfg.Sealer)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a, err := newApp(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	session, err := st.CreateToken(ctx, "owner", store.ScopeSession, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: "__Host-attn", Value: session})
		r.Header.Set("Origin", cfg.Origin)
		r.Header.Set("Tailscale-User-Login", "owner@example.com")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		a.owner.ServeHTTP(w, r)
		return w
	}
	w := request("GET", "/sources/new?type=github", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Read-only") {
		t.Fatalf("form: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), `name="enable" checked`) {
		t.Fatal("GitHub form defaults enabled")
	}
	w = request("POST", "/sources/new", "type=github&label=work&token=FIXTURE-READONLY-TOKEN&skip_test=on")
	if w.Code != 303 {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	account, err := st.Account(ctx, "github:work")
	if err != nil || account.Enabled {
		t.Fatalf("not disabled: %+v %v", account, err)
	}
	if err := st.MarkRefStatus(ctx, "github", false, time.Now()); err != nil {
		t.Fatal(err)
	}
	w = request("GET", "/sources", "")
	if !strings.Contains(w.Body.String(), "Reference checks") || !strings.Contains(w.Body.String(), "upstream unknown") || strings.Contains(w.Body.String(), "FIXTURE-READONLY-TOKEN") {
		t.Fatalf("status: %s", w.Body)
	}
	// Definitive first-pass absence must be visible as unknown, not success.
	absent := func(context.Context, ref.Ref, time.Time) ref.Result {
		return ref.Result{Outcome: ref.Unknown, Absent: true}
	}
	a.refs.Checkers = map[string]refcheck.Check{"mail": absent, "donetick": absent}
	for _, r := range []string{"mail:never-seen@example.com", "donetick:12"} {
		if _, err := a.p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:fixture", DeliveryID: r, Refs: []string{r}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.refs.Pass(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	w = request("GET", "/sources", "")
	for _, scheme := range []string{"mail", "donetick"} {
		if !strings.Contains(w.Body.String(), "<strong>"+scheme+"</strong><div class=\"meta\">no successful check yet · <span class=\"bad\">upstream unknown</span>") {
			t.Fatalf("first-absence status missing for %s: %s", scheme, w.Body)
		}
	}
}
