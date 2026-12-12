package main

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/sig"
	"github.com/lawzava/attn/internal/store"
)

var ciKey, otherKey = strings.Repeat("a", 32), strings.Repeat("b", 32)

func appFixture(t *testing.T, public string) *app {
	t.Helper()
	m := base()
	m["ATTN_DATA_DIR"] = t.TempDir()
	m["ATTN_APPS"] = "ci:attention,other-app:fyi"
	m["ATTN_APP_SECRET_CI"], m["ATTN_APP_SECRET_OTHER_APP"] = ciKey, otherKey
	m["ATTN_PUBLIC_INGEST"] = public
	cfg, err := loadConfig(env(m), true)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dbPath(cfg), cfg.Sealer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	a, err := newApp(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func appPost(t *testing.T, h http.Handler, name, key, body string, code int, want string) {
	t.Helper()
	r := httptest.NewRequest("POST", "/in/app/"+name, strings.NewReader(body))
	sig.Sign(r.Header, []byte(key), []byte(body), time.Now())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != code || want != "" && strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("got %d %s, want %d %s", w.Code, w.Body, code, want)
	}
}

func TestAppLifecycle(t *testing.T) {
	a := appFixture(t, "")
	ctx, now := t.Context(), time.Now()
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prev)
	const (
		open    = `{"op":"open","id":"fixture-id","group":"fixture-group","title":"fixture-title","severity":"urgent","link":"https://example.org/fixture-link","expires_at":"2099-01-01T00:00:00Z"}`
		status  = `{"op":"status","group":"fixture-group"}`
		resolve = `{"op":"resolve","group":"fixture-group","id":"done"}`
		ok      = `{"status":"ok"}`
		active  = `{"state":"active"}`
	)
	post := func(body string, code int, want string) {
		t.Helper()
		appPost(t, a.internal, "ci", ciKey, body, code, want)
	}
	post(open, 200, ok)
	post(open, 409, `{"status":"duplicate"}`)
	post(status, 200, active)
	appPost(t, a.internal, "other-app", ciKey, status, 401, "")
	appPost(t, a.internal, "fixture-unknown", ciKey, status, 401, "")
	appPost(t, a.internal, "other-app", otherKey, status, 404, "")
	appPost(t, a.internal, "other-app", otherKey, resolve, 200, ok)
	appPost(t, a.internal, "other-app", otherKey, status, 404, "")
	post(`{"op":"status","group":"fixture-grou_"}`, 404, "")
	items, err := a.st.Items(ctx, store.ListOpen, now)
	if err != nil || len(items) != 1 {
		t.Fatalf("items: %v %v", items, err)
	}
	it := items[0]
	if it.Reason != "App · ci" || it.AccountID != "app:ci" || it.Source != "app" || it.Kind != model.KindCustom || it.Severity != model.Attention || it.Link != "https://example.org/fixture-link" || it.ExpiresAt.Year() != 2099 {
		t.Fatalf("unexpected item %+v", it)
	}
	if err := a.st.Share(ctx, it.ID, "fixture-shared", now); err != nil {
		t.Fatal(err)
	}
	if err := a.st.Snooze(ctx, it.ID, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	post(status, 200, active)
	if err := a.st.Ack(ctx, it.ID, now); err != nil {
		t.Fatal(err)
	}
	post(status, 200, active)
	post(`{"op":"open","group":"fixture-group","id":"2","title":"updated"}`, 200, ok)
	if updated, err := a.st.Item(ctx, it.ID); err != nil || updated.Count != 2 || updated.Summary != "updated" || updated.State != model.ItemOpen {
		t.Fatalf("update: %+v %v", updated, err)
	}
	appPost(t, a.internal, "other-app", otherKey, open, 200, ok)
	post(resolve, 200, ok)
	post(status, 200, `{"state":"resolved"}`)
	appPost(t, a.internal, "other-app", otherKey, status, 200, active)
	post(strings.Replace(open, "fixture-id", "3", 1), 200, ok)
	post(resolve, 409, `{"status":"duplicate"}`)
	post(status, 200, active)
	reopened, err := a.st.Items(ctx, store.ListOpen, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range reopened {
		if item.AccountID == "app:ci" {
			if err := a.st.Dismiss(ctx, item.ID, now); err != nil {
				t.Fatal(err)
			}
		}
	}
	post(status, 200, `{"state":"resolved"}`)
	if strings.Contains(logs.String(), "fixture-") || strings.Contains(logs.String(), ciKey) {
		t.Fatal("logged app content")
	}
}

func TestAppRoutingAndValidation(t *testing.T) {
	const read = `{"op":"status","group":"x"}`
	a := appFixture(t, "webhook")
	appPost(t, a.owner, "ci", ciKey, read, 404, "")
	pub := appFixture(t, "app")
	appPost(t, pub.owner, "ci", otherKey, read, 401, "")
	appPost(t, pub.owner, "ci", ciKey, read, 404, `{"error":"not found"}`)
	appPost(t, a.internal, "ci", ciKey, strings.Repeat("x", 65537), 413, "")
	const prefix = `{"op":"open","id":"1","group":"x","title":"test",`
	for _, body := range []string{
		`{}`, read + `{}`, `{"op":"read","group":"x"}`, `{"op":"resolve","group":"x"}`,
		`{"op":"resolve","id":"1","group":"x","title":""}`, `{"op":"status","group":"x","id":"1"}`,
		`{"op":"open","id":"1","title":"test"}`, `{"op":"open","group":"x","title":"test"}`,
		`{"op":"open","group":"x","id":"1","title":"  "}`, `{"op":"status","group":"a|b"}`,
		`{"op":"resolve","group":"x","id":"a/b"}`, `{"op":"status","group":"` + strings.Repeat("x", 129) + `"}`,
		`{"op":"open","id":"1","group":"x","title":"` + strings.Repeat("界", 201) + `"}`,
		prefix + `"group":"y"}`, prefix + `"Title":"x"}`, prefix + `"severity":"bad"}`, prefix + `"link":null}`,
		prefix + `"refs":[]}`, prefix + `"account":"app:other-app"}`, prefix + `"link":"javascript:x"}`, prefix + `"expires_at":"bad"}`,
	} {
		appPost(t, a.internal, "ci", ciKey, body, 400, "")
	}
	appPost(t, a.internal, "ci", ciKey, `{"op":"open","id":"1","group":"x","title":"`+strings.Repeat("界", 200)+`"}`, 200, `{"status":"ok"}`)
}

func TestAppConfigRejectsBadSendersAndSharedKeys(t *testing.T) {
	for _, overrides := range []map[string]string{
		{"ATTN_APPS": "BAD:urgent"}, {"ATTN_APPS": "ci:bad"}, {"ATTN_APP_SECRET_CI": ""}, {"ATTN_APP_SECRET_CI": "short"},
		{"ATTN_APPS": "ci:fyi,b:urgent", "ATTN_APP_SECRET_B": ciKey},
		{"ATTN_VPS_SECRET": ciKey}, {"ATTN_SIGNAL_SECRET": ciKey},
		{"ATTN_COOLIFY_TOKEN": ciKey}, {"ATTN_DONETICK_HOOK_TOKEN": ciKey},
		{"ATTN_WEBHOOK_SENDERS": "ci:urgent", "ATTN_WEBHOOK_SECRET_CI": ciKey},
	} {
		m := base()
		m["ATTN_APPS"], m["ATTN_APP_SECRET_CI"] = "ci:attention", ciKey
		for k, v := range overrides {
			m[k] = v
		}
		if _, err := loadConfig(env(m), true); err == nil || strings.Contains(err.Error(), ciKey) {
			t.Fatal("bad app config accepted or leaked key")
		}
	}
}
