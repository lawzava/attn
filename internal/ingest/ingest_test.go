package ingest

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/pipeline"
	"github.com/lawzava/attn/internal/rules"
	"github.com/lawzava/attn/internal/seal"
	"github.com/lawzava/attn/internal/sig"
	"github.com/lawzava/attn/internal/store"
)

var (
	vpsSecret = []byte("vps-secret-vps-secret-vps-secret")
	ciSecret  = []byte("ci-secret-ci-secret-ci-secret-ci")
	now       = time.Date(2026, 10, 27, 9, 0, 0, 0, time.UTC)
)

const coolifyToken = "coolify-path-token-0123456789abcdef"
const donetickToken = "donetick-path-token-0123456789abcd"

type fixture struct {
	h     http.Handler
	st    *store.Store
	kicks atomic.Int32
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	s, _ := seal.New(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"), s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	senders := map[string]Sender{"ci": {Secret: ciSecret, MaxSeverity: model.Attention}}
	p := pipeline.New(st, rules.Policy{Ceilings: Ceilings(senders)})
	p.Now = func() time.Time { return now }
	f := &fixture{st: st}
	f.h = New(Config{
		VPSSecret:     vpsSecret,
		Senders:       senders,
		CoolifyToken:  coolifyToken,
		DonetickToken: donetickToken,
		OnDonetick:    func() { f.kicks.Add(1) },
		Now:           func() time.Time { return now },
	}, p)
	return f
}

func (f *fixture) post(path string, body string, secret []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if secret != nil {
		sig.Sign(req.Header, secret, []byte(body), now)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	return w
}

func (f *fixture) open(t *testing.T) []model.Item {
	t.Helper()
	items, err := f.st.Items(context.Background(), store.ListOpen, now)
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func TestVPSAlertSignedDuplicateUnsignedStale(t *testing.T) {
	f := newFixture(t)
	body := `{"id":"u1","type":"alert","name":"vps-backup.service","severity":"urgent","summary":"vps-backup.service failed"}`
	if w := f.post("/in/vps", body, vpsSecret); w.Code != http.StatusOK {
		t.Fatalf("signed: %d %s", w.Code, w.Body)
	}
	items := f.open(t)
	if len(items) != 1 || items[0].AccountID != "vps:default" || items[0].Kind != model.KindVPSAlert || items[0].Severity != model.Urgent {
		t.Fatalf("items: %+v", items)
	}
	if w := f.post("/in/vps", body, vpsSecret); w.Code != http.StatusConflict {
		t.Fatalf("replay: %d", w.Code)
	}
	if w := f.post("/in/vps", strings.Replace(body, "u1", "u2", 1), nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned: %d", w.Code)
	}
	if w := f.post("/in/vps", strings.Replace(body, "u1", "u3", 1), []byte("wrong-secret-wrong-secret-wrong!")); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong secret: %d", w.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/in/vps", strings.NewReader(body))
	sig.Sign(req.Header, vpsSecret, []byte(body), now.Add(-6*time.Minute))
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("stale: %d", w.Code)
	}
	if len(f.open(t)) != 1 {
		t.Fatal("a rejected request created an item")
	}
	// The unit recovering resolves the alert.
	if w := f.post("/in/vps", `{"id":"u9","type":"resolve","name":"vps-backup.service"}`, vpsSecret); w.Code != http.StatusOK {
		t.Fatalf("resolve: %d %s", w.Code, w.Body)
	}
	if len(f.open(t)) != 0 {
		t.Fatal("resolve left the alert open")
	}
}

func TestVPSHeartbeat(t *testing.T) {
	f := newFixture(t)
	if w := f.post("/in/vps", `{"id":"h1","type":"heartbeat","name":"vps-backup"}`, vpsSecret); w.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body)
	}
	hb, _ := f.st.Heartbeats(context.Background())
	if !hb["vps-backup"].Equal(now) {
		t.Fatalf("heartbeat not recorded: %v", hb)
	}
	if len(f.open(t)) != 0 {
		t.Fatal("a heartbeat created an item")
	}
}

func TestBadBodies(t *testing.T) {
	f := newFixture(t)
	big := `{"id":"b","type":"alert","name":"x","summary":"` + strings.Repeat("a", MaxBody) + `"}`
	if w := f.post("/in/vps", big, vpsSecret); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized: %d", w.Code)
	}
	for _, b := range []string{`not json`, `{"type":"alert","name":"x"}`, `{"id":"x","type":"nope","name":"x"}`, `{"id":"x","type":"alert"}`} {
		if w := f.post("/in/vps", b, vpsSecret); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", b, w.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/in/vps", nil)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", w.Code)
	}
}

func TestWebhookSenderCeilingAndPrivacy(t *testing.T) {
	f := newFixture(t)
	if w := f.post("/in/webhook/nobody", `{"id":"1","title":"x"}`, ciSecret); w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown sender: %d", w.Code)
	}
	if w := f.post("/in/webhook/ci", `{"id":"1","title":"Build broke","severity":"urgent","link":"javascript:alert(1)"}`, ciSecret); w.Code != http.StatusOK {
		t.Fatalf("webhook: %d %s", w.Code, w.Body)
	}
	items := f.open(t)
	if len(items) != 1 || items[0].Severity != model.Attention || items[0].Visibility != model.Private || items[0].Link != "" {
		t.Fatalf("items: %+v", items)
	}
	// A sender cannot ask for household visibility.
	if w := f.post("/in/webhook/ci", `{"id":"2","title":"x","visibility":"household"}`, ciSecret); w.Code != http.StatusBadRequest {
		t.Fatalf("visibility field: %d", w.Code)
	}
	// The VPS secret does not sign for a webhook sender.
	if w := f.post("/in/webhook/ci", `{"id":"3","title":"x"}`, vpsSecret); w.Code != http.StatusUnauthorized {
		t.Fatalf("cross-secret: %d", w.Code)
	}
}

func TestWebhookRateLimit(t *testing.T) {
	f := newFixture(t)
	var limited bool
	for i := 0; i < 200; i++ {
		w := f.post("/in/webhook/ci", `{"id":"r`+strings.Repeat("x", i)+`","title":"x"}`, ciSecret)
		if w.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("no rate limit after 200 requests")
	}
}

func TestCoolify(t *testing.T) {
	f := newFixture(t)
	failed := `{"success":false,"event":"deployment_failed","message":"Deployment failed","application_name":"sample-app","application_uuid":"e499","deployment_uuid":"d1","deployment_url":"http://192.0.2.9:8000/x"}`
	if w := f.post("/in/coolify/wrong-token-wrong-token-wrong-token", failed, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", w.Code)
	}
	if w := f.post("/in/coolify/"+coolifyToken, failed, nil); w.Code != http.StatusOK {
		t.Fatalf("failed: %d %s", w.Code, w.Body)
	}
	items := f.open(t)
	if len(items) != 1 || items[0].AccountID != "coolify:default" || items[0].Kind != model.KindVPSAlert || !strings.Contains(items[0].Summary, "sample-app") {
		t.Fatalf("items: %+v", items)
	}
	ok := `{"success":true,"event":"deployment_success","message":"New version successfully deployed","application_name":"sample-app","application_uuid":"e499","deployment_uuid":"d2"}`
	f.post("/in/coolify/"+coolifyToken, ok, nil)
	if len(f.open(t)) != 0 {
		t.Fatal("deployment success did not resolve the failure")
	}
	test := `{"success":true,"event":"test","message":"This is a test webhook notification from Coolify."}`
	f.post("/in/coolify/"+coolifyToken, test, nil)
	if items := f.open(t); len(items) != 1 || items[0].Severity != model.FYI {
		t.Fatalf("test event: %+v", items)
	}
}

func TestDonetickHookOnlyKicks(t *testing.T) {
	f := newFixture(t)
	if w := f.post("/in/donetick/nope-nope-nope-nope-nope-nope-nope", `{}`, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", w.Code)
	}
	if w := f.post("/in/donetick/"+donetickToken, `{"anything":"goes"}`, nil); w.Code != http.StatusAccepted {
		t.Fatalf("hook: %d", w.Code)
	}
	if f.kicks.Load() != 1 || len(f.open(t)) != 0 {
		t.Fatalf("kicks %d", f.kicks.Load())
	}
}

func TestHeartbeatReplayIsDuplicate(t *testing.T) {
	f := newFixture(t)
	b := `{"id":"h1","type":"heartbeat","name":"vps-backup"}`
	f.post("/in/vps", b, vpsSecret)
	if w := f.post("/in/vps", b, vpsSecret); w.Code != http.StatusConflict {
		t.Fatalf("heartbeat replay: %d", w.Code)
	}
}
