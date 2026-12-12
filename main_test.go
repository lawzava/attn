package main

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/sig"
	"github.com/lawzava/attn/internal/store"
)

func testConfig(t *testing.T) *Config {
	t.Helper()
	m := base()
	m["ATTN_DATA_DIR"] = t.TempDir()
	m["ATTN_VPS_SECRET"] = strings.Repeat("v", 32)
	m["ATTN_COOLIFY_TOKEN"] = strings.Repeat("c", 32)
	m["ATTN_SIGNAL_SECRET"] = strings.Repeat("s", 32)
	m["ATTN_WEBHOOK_SENDERS"] = "ci:attention"
	m["ATTN_WEBHOOK_SECRET_CI"] = strings.Repeat("w", 32)
	m["ATTN_TAILSCALE_LOGIN"] = "owner@example.com"
	m["ATTN_OWNER_COUNTS"] = "true"
	cfg, err := loadConfig(env(m), true)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func runTool(t *testing.T, cfg *Config, stdin string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := tool(cfg, args, strings.NewReader(stdin), &out)
	return out.String(), err
}

func TestBackupDue(t *testing.T) {
	loc, _ := time.LoadLocation("Europe/Helsinki")
	at := func(h, m int) time.Time { return time.Date(2026, 10, 27, h, m, 0, 0, loc) }
	cases := []struct {
		now  time.Time
		last string
		want bool
	}{
		{at(2, 59), "2026-10-26", false},
		{at(3, 0), "2026-10-26", true},
		{at(3, 1), "2026-10-27", false},
		{at(14, 0), "", true}, // started after 03:00 with no backup today
	}
	for _, c := range cases {
		if got, _ := backupDue(c.now, 3, 0, c.last); got != c.want {
			t.Errorf("%s last=%s: got %t", c.now.Format("15:04"), c.last, got)
		}
	}
}

func TestCredsSetReadsStdinAndNeverEchoes(t *testing.T) {
	cfg := testConfig(t)
	out, err := runTool(t, cfg, `{"host":"imap.mailbox.org:993","password":"FIXTURE-PASSWORD"}`, "creds", "set", "imap:mailbox")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "FIXTURE-PASSWORD") || !strings.Contains(out, "disabled") {
		t.Fatalf("output: %s", out)
	}
	if _, err := runTool(t, cfg, `not json`, "creds", "set", "imap:mailbox"); err == nil {
		t.Fatal("non-JSON credentials accepted")
	}
	out, _ = runTool(t, cfg, "", "accounts")
	if !strings.Contains(out, "imap:mailbox") || strings.Contains(out, "FIXTURE") {
		t.Fatalf("accounts: %s", out)
	}
}

func TestTokenCreateIssuesOnlyHouseholdTokens(t *testing.T) {
	cfg := testConfig(t)
	if _, err := runTool(t, cfg, "", "token", "create", "--principal", "x", "--scope", store.ScopeSession); err == nil {
		t.Fatal("session token issued from the CLI")
	}
	out, err := runTool(t, cfg, "", "token", "create", "--principal", "household-display")
	if err != nil || !strings.HasPrefix(out, "attn_") {
		t.Fatalf("token: %q %v", out, err)
	}
}

// TestBackupRestoresLocally writes a backup through the CLI, then restores it
// into a fresh data directory and serves the same item from it.
func TestBackupRestoresLocally(t *testing.T) {
	cfg := testConfig(t)
	st, _ := store.Open(dbPath(cfg), cfg.Sealer)
	a, _ := newApp(cfg, st)
	_, err := a.p.Ingest(context.Background(), model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: "1",
		Kind: model.KindVPSAlert, Summary: "disk 91%"})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	_, _ = runTool(t, cfg, `{"token":"t"}`, "creds", "set", "donetick:home")
	if out, err := runTool(t, cfg, "", "backup"); err != nil {
		t.Fatalf("backup: %v %s", err, out)
	}
	out, err := runTool(t, cfg, "", "verify-backup", backupPath(cfg))
	if err != nil || !strings.Contains(out, "1 items, 1 accounts") {
		t.Fatalf("verify: %q %v", out, err)
	}

	// Restore: copy the backup into a new data dir as attn.db and open it.
	restored := *cfg
	restored.DataDir = t.TempDir()
	b, _ := os.ReadFile(backupPath(cfg))
	if err := os.WriteFile(dbPath(&restored), b, 0o600); err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(dbPath(&restored), restored.Sealer)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	items, _ := st2.Items(context.Background(), store.ListOpen, time.Now())
	if len(items) != 1 || items[0].Summary != "disk 91%" {
		t.Fatalf("restored items: %+v", items)
	}

	// The wrong key cannot use the backup.
	wrong := map[string]string{"ATTN_MASTER_KEY": "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=", "ATTN_DATA_DIR": cfg.DataDir}
	wcfg, _ := loadConfig(env(wrong), false)
	if _, err := runTool(t, wcfg, "", "verify-backup", backupPath(cfg)); err == nil {
		t.Fatal("backup verified with the wrong key")
	}
}

func TestPurgeCommand(t *testing.T) {
	cfg := testConfig(t)
	_, _ = runTool(t, cfg, `{"a":1}`, "creds", "set", "slack:acme")
	out, err := runTool(t, cfg, "", "purge", "--account", "slack:acme")
	if err != nil || !strings.Contains(out, "Purged slack:acme") {
		t.Fatalf("purge: %q %v", out, err)
	}
	out, _ = runTool(t, cfg, "", "accounts")
	if strings.Contains(out, "slack:acme") {
		t.Fatal("account survived purge")
	}
}

// TestLogsCarryNoContent drives content through every path that logs and
// greps the captured log for it.
func TestLogsCarryNoContent(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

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
	fixtures := []string{"FIXTURE-SUMMARY", "FIXTURE-ACTOR", "FIXTURE-TITLE", "FIXTURE-LINK", "FIXTURE-CREDS",
		"FIXTURE-SIGNAL", "FIXTURE-COOLIFY", "FIXTURE-HOUSEHOLD", "FIXTURE-BAD-JSON", "FIXTURE-REF"}

	post := func(path, body string, secret []byte) int {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		if secret != nil {
			sig.Sign(req.Header, secret, []byte(body), time.Now())
		}
		w := httptest.NewRecorder()
		a.internal.ServeHTTP(w, req)
		return w.Code
	}
	if c := post("/in/vps", `{"id":"1","type":"alert","name":"unit","severity":"urgent","summary":"FIXTURE-SUMMARY","link":"https://x.example/FIXTURE-LINK"}`, cfg.VPSSecret); c != 200 {
		t.Fatalf("vps: %d", c)
	}
	post("/in/vps", `{"id":"2","type":"alert","name":"unit","summary":"FIXTURE-SUMMARY"}`, []byte("wrong-wrong-wrong-wrong-wrong-wrong"))
	post("/in/vps", `{"id":"3","type":"alert","name":"FIXTURE-BAD-JSON"`, cfg.VPSSecret)
	post("/in/vps", `{"id":"3","type":"nope","name":"x","summary":"FIXTURE-BAD-JSON"}`, cfg.VPSSecret)
	post("/in/webhook/ci", `{"id":"w1","title":"FIXTURE-TITLE","severity":"urgent"}`, cfg.Senders["ci"].Secret)
	post("/in/webhook/ci", `{"id":"w2","title":"FIXTURE-TITLE","visibility":"household"}`, cfg.Senders["ci"].Secret)
	post("/in/coolify/"+cfg.CoolifyToken, `{"success":false,"event":"deployment_failed","message":"FIXTURE-COOLIFY","application_name":"FIXTURE-COOLIFY","application_uuid":"u1"}`, nil)
	post("/in/signal", `{"id":"s1","from":"FIXTURE-ACTOR","text":"FIXTURE-SIGNAL"}`, cfg.SignalSecret)
	if c := post("/in/vps", `{"id":"ref","type":"alert","name":"reference","refs":["mail:<FIXTURE-REF@example.com>"]}`, cfg.VPSSecret); c != 200 {
		t.Fatalf("reference: %d", c)
	}
	post("/in/webhook/ci", `{"id":"ref-resolve","state":"resolved","refs":["mail:FIXTURE-REF@example.com"]}`, cfg.Senders["ci"].Secret)

	session, _ := st.CreateToken(context.Background(), "owner", store.ScopeSession, time.Hour, time.Now())
	owner := func(method, path, form string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(form))
		req.Header.Set("Tailscale-User-Login", "owner@example.com")
		req.Header.Set("Origin", cfg.Origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "__Host-attn", Value: session})
		w := httptest.NewRecorder()
		a.owner.ServeHTTP(w, req)
		return w.Code
	}
	if c := owner("GET", "/", ""); c != 200 {
		t.Fatalf("inbox: %d", c)
	}
	owner("POST", "/sources/creds", "account=imap:mbox&creds="+url.QueryEscape(`{"password":"FIXTURE-CREDS"}`))
	owner("POST", "/sources/creds", "account=imap:mbox&creds=FIXTURE-CREDS-not-json")
	owner("POST", "/items/1/share", "text=FIXTURE-HOUSEHOLD")
	owner("POST", "/items/1/ack", "")
	owner("GET", "/sources", "")

	tok, _ := st.CreateToken(context.Background(), "household-display", store.ScopeHousehold, 0, time.Now())
	req := httptest.NewRequest("GET", "/v1/household", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	a.internal.ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), "FIXTURE-HOUSEHOLD") {
		t.Fatalf("household share did not happen: %s", w.Body)
	}
	_ = a.p.CheckHeartbeats(context.Background(), map[string]time.Duration{"vps-backup": time.Minute}, time.Now().Add(time.Hour))
	a.p.Wait()

	logs := buf.String()
	if !strings.Contains(logs, "ingest source=vps") {
		t.Fatalf("logs were not captured:\n%s", logs)
	}
	for _, f := range fixtures {
		if strings.Contains(logs, f) {
			t.Errorf("log contains %q:\n%s", f, logs)
		}
	}
	for _, secret := range [][]byte{cfg.VPSSecret, []byte(cfg.CoolifyToken), cfg.SignalSecret, cfg.Senders["ci"].Secret, []byte(session), []byte(tok)} {
		if strings.Contains(logs, string(secret)) {
			t.Error("log contains a secret")
		}
	}
}

func TestIngestAccountNames(t *testing.T) {
	m := base()
	m["ATTN_DATA_DIR"] = t.TempDir()
	m["ATTN_VPS_SECRET"] = strings.Repeat("v", 32)
	m["ATTN_COOLIFY_TOKEN"] = strings.Repeat("c", 32)
	m["ATTN_VPS_NAME"] = "server"
	m["ATTN_COOLIFY_NAME"] = "deployments"
	cfg, err := loadConfig(env(m), true)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dbPath(cfg), cfg.Sealer)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a, err := newApp(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		"/in/vps":                         `{"id":"1","type":"alert","name":"disk"}`,
		"/in/coolify/" + cfg.CoolifyToken: `{"success":false,"event":"deployment_failed","application_uuid":"app","deployment_uuid":"d1"}`,
	} {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		if path == "/in/vps" {
			sig.Sign(req.Header, cfg.VPSSecret, []byte(body), time.Now())
		}
		w := httptest.NewRecorder()
		a.internal.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("ingest: %d", w.Code)
		}
	}
	items, err := st.Items(context.Background(), store.ListOpen, time.Now())
	if err != nil || len(items) != 2 {
		t.Fatalf("open items: %d, %v", len(items), err)
	}
	accounts := map[string]string{}
	for _, item := range items {
		accounts[item.Source] = item.AccountID
	}
	if accounts["vps"] != "vps:server" || accounts["coolify"] != "coolify:deployments" {
		t.Fatalf("accounts: %v", accounts)
	}
}

func TestPublicIngestExposesOnlyTheListedEndpoints(t *testing.T) {
	m := base()
	m["ATTN_DATA_DIR"] = t.TempDir()
	m["ATTN_VPS_SECRET"] = strings.Repeat("v", 32)
	m["ATTN_COOLIFY_TOKEN"] = strings.Repeat("c", 32)
	m["ATTN_PUBLIC_INGEST"] = "vps"
	cfg, err := loadConfig(env(m), true)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := store.Open(dbPath(cfg), cfg.Sealer)
	defer st.Close()
	a, err := newApp(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	post := func(path, body string, secret []byte) int {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		if secret != nil {
			sig.Sign(req.Header, secret, []byte(body), time.Now())
		}
		w := httptest.NewRecorder()
		a.owner.ServeHTTP(w, req)
		return w.Code
	}
	if c := post("/in/vps", `{"id":"p1","type":"heartbeat","name":"x"}`, cfg.VPSSecret); c != http.StatusOK {
		t.Fatalf("public /in/vps: %d", c)
	}
	if c := post("/in/vps", `{"id":"p2","type":"heartbeat","name":"x"}`, nil); c != http.StatusUnauthorized {
		t.Fatalf("unsigned public /in/vps: %d", c)
	}
	if c := post("/in/coolify/"+cfg.CoolifyToken, `{"success":true,"event":"test"}`, nil); c != http.StatusNotFound {
		t.Fatalf("public /in/coolify: %d", c)
	}
	if c := post("/in/webhook/ci", `{}`, nil); c != http.StatusNotFound {
		t.Fatalf("public /in/webhook not listed but served: %d", c)
	}
}

func TestPasskeysResetRemovesPasskeysAndSessions(t *testing.T) {
	cfg := testConfig(t)
	st, _ := store.Open(dbPath(cfg), cfg.Sealer)
	ctx := context.Background()
	_ = st.SavePasskey(ctx, []byte("id1"), []byte(`{}`), time.Now())
	sess, _ := st.CreateToken(ctx, "owner", store.ScopeSession, time.Hour, time.Now())
	st.Close()
	out, err := runTool(t, cfg, "", "passkeys", "reset")
	if err != nil || !strings.Contains(out, "Removed 1 passkeys and 1 sessions") {
		t.Fatalf("reset: %q %v", out, err)
	}
	st, _ = store.Open(dbPath(cfg), cfg.Sealer)
	defer st.Close()
	if pk, _ := st.Passkeys(ctx); len(pk) != 0 {
		t.Fatal("passkeys survived")
	}
	if _, err := st.LookupToken(ctx, sess, time.Now()); err == nil {
		t.Fatal("session survived")
	}
}
