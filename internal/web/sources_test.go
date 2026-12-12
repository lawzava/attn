package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

var checkErr error

func sourceTypes() []SourceType {
	return []SourceType{
		{ID: "imap", Name: "Mail (IMAP)", Summary: "mailbox.org inbox", LabelDefault: "mailbox",
			Steps: []Step{{Text: "Create an app password", LinkText: "mailbox.org", Link: "https://login.mailbox.org"}},
			Fields: []Field{
				{Key: "host", Label: "Server", Default: "imap.mailbox.org:993", Required: true},
				{Key: "username", Label: "Address", Required: true},
				{Key: "password", Label: "App password", Kind: KindSecret, Required: true},
				{Key: "folder", Label: "Folder", Default: "INBOX"},
				{Key: "vip", Label: "VIP senders", Kind: KindList},
			},
			Check: func(context.Context, []byte) error { return checkErr }},
		{ID: "gcal", Name: "Google Calendar", LabelDefault: "work", ConnectURL: "/oauth/google/start",
			Fields: []Field{
				{Key: "client_id", Label: "Client ID", Required: true},
				{Key: "client_secret", Label: "Client secret", Kind: KindSecret, Required: true},
			}},
		{ID: "telegram", Name: "Telegram", Fields: []Field{{Key: "owner_id", Label: "Your user id", Kind: KindNumber, Required: true}}},
	}
}

func newSourcesFixture(t *testing.T) (*fixture, map[string]string) {
	t.Helper()
	checkErr = nil
	f := newFixture(t, func(c *Config) { c.TailscaleLogin = ""; c.SourceTypes = sourceTypes() })
	hdr := map[string]string{"Cookie": sessionCookie + "=" + f.session(t), "Origin": origin,
		"Content-Type": "application/x-www-form-urlencoded"}
	return f, hdr
}

func form(v map[string]string) *strings.Reader {
	q := url.Values{}
	for k, x := range v {
		q.Set(k, x)
	}
	return strings.NewReader(q.Encode())
}

func storedCreds(t *testing.T, f *fixture, id string) map[string]any {
	t.Helper()
	raw, err := f.st.Creds(context.Background(), id)
	if err != nil {
		t.Fatalf("creds %s: %v", id, err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}

func TestAddSourceFormNeedsSessionAndShowsSteps(t *testing.T) {
	f, hdr := newSourcesFixture(t)
	if w := do(f.owner, "GET", "/sources/new?type=imap", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", w.Code)
	}
	w := do(f.owner, "GET", "/sources/new?type=imap", nil, hdr)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "imap.mailbox.org:993") || !strings.Contains(body, `href="https://login.mailbox.org"`) ||
		!strings.Contains(body, `type="password"`) {
		t.Fatalf("form: %d %s", w.Code, body)
	}
	if w := do(f.owner, "GET", "/sources/new?type=nope", nil, hdr); w.Code != http.StatusNotFound {
		t.Fatalf("unknown type: %d", w.Code)
	}
	if w := do(f.owner, "GET", "/sources", nil, hdr); !strings.Contains(w.Body.String(), "/sources/new?type=imap") {
		t.Fatal("sources page lacks the add link")
	}
}

func TestDonetickDestinationBeforeTestOrSave(t *testing.T) {
	called := false
	f := newFixture(t, func(c *Config) {
		c.SourceTypes = []SourceType{{ID: "donetick", Name: "Donetick",
			Fields: []Field{{Key: "url", Label: "Address", Required: true}},
			Check:  func(context.Context, []byte) error { called = true; return nil }}}
	})
	h := ownerHdr(f.session(t))
	h["Origin"], h["Content-Type"] = origin, "application/x-www-form-urlencoded"
	for _, address := range []string{"", "not a URL"} {
		for _, skip := range []string{"", "on"} {
			w := do(f.owner, "POST", "/sources/new", form(map[string]string{"type": "donetick", "label": "home", "url": address, "skip_test": skip}), h)
			if called || w.Code != 200 {
				t.Errorf("tested or saved %q: %d", address, w.Code)
			}
		}
	}
	w := do(f.owner, "POST", "/sources/creds", form(map[string]string{"account": "donetick:home", "creds": `{}`}), h)
	if !strings.Contains(w.Header().Get("Location"), "err=1") {
		t.Error("raw form accepted no address")
	}
	if accounts, err := f.st.Accounts(context.Background()); err != nil || len(accounts) != 0 {
		t.Fatalf("unexpected save: %d %v", len(accounts), err)
	}
	w = do(f.owner, "POST", "/sources/new", form(map[string]string{"type": "donetick", "label": "home", "url": "https://chores.example.org"}), h)
	if !called || w.Code != 303 {
		t.Fatal("explicit address was not tested and saved")
	}
	w = do(f.owner, "GET", "/sources/edit?account=donetick:home", nil, h)
	if !strings.Contains(w.Body.String(), `value="https://chores.example.org"`) {
		t.Fatal("saved destination not retained on edit")
	}
}

func TestAddSourceSavesTestedCredsAndEnables(t *testing.T) {
	f, hdr := newSourcesFixture(t)
	ctx := context.Background()
	w := do(f.owner, "POST", "/sources/new", form(map[string]string{"type": "imap", "label": "mailbox",
		"host": "imap.mailbox.org:993", "username": "me@example.org"}), hdr)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "App password") || !strings.Contains(w.Body.String(), "is required") {
		t.Fatalf("missing password: %d", w.Code)
	}
	if _, err := f.st.Account(ctx, "imap:mailbox"); err == nil {
		t.Fatal("saved without a required field")
	}
	w = do(f.owner, "POST", "/sources/new", form(map[string]string{"type": "imap", "label": "mailbox",
		"host": "imap.mailbox.org:993", "username": "me@example.org", "password": "S3CRET-PW",
		"vip": "boss@example.com\n@family.example.org, ", "enable": "on"}), hdr)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	m := storedCreds(t, f, "imap:mailbox")
	vip, _ := m["vip"].([]any)
	if m["password"] != "S3CRET-PW" || m["folder"] != "INBOX" || len(vip) != 2 || vip[1] != "@family.example.org" {
		t.Fatalf("creds %v", m)
	}
	if a, _ := f.st.Account(ctx, "imap:mailbox"); !a.Enabled {
		t.Fatal("not enabled")
	}
	if w := do(f.owner, "POST", "/sources/new", form(map[string]string{"type": "imap", "label": "mailbox",
		"username": "x", "password": "y"}), hdr); !strings.Contains(w.Body.String(), "already exists") {
		t.Fatal("duplicate account accepted")
	}
}

func TestFailedTestBlocksSaveUnlessSkipped(t *testing.T) {
	f, hdr := newSourcesFixture(t)
	checkErr = errors.New("the server refused the username or password")
	v := map[string]string{"type": "imap", "label": "mailbox", "host": "h:993", "username": "u", "password": "PW-NOT-ECHOED"}
	w := do(f.owner, "POST", "/sources/new", form(v), hdr)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "refused the username") || strings.Contains(w.Body.String(), "PW-NOT-ECHOED") {
		t.Fatalf("failed test: %d", w.Code)
	}
	if _, err := f.st.Account(context.Background(), "imap:mailbox"); err == nil {
		t.Fatal("saved after a failed test")
	}
	v["skip_test"] = "on"
	if w := do(f.owner, "POST", "/sources/new", form(v), hdr); w.Code != http.StatusSeeOther {
		t.Fatalf("skip test: %d", w.Code)
	}
}

func TestEditKeepsSecretsAndUnknownKeys(t *testing.T) {
	f, hdr := newSourcesFixture(t)
	_ = f.st.SetCreds(context.Background(), "gcal:work", []byte(`{"client_id":"cid","client_secret":"OLD-SECRET","refresh_token":"RT-KEEP"}`))
	w := do(f.owner, "GET", "/sources/edit?account=gcal:work", nil, hdr)
	if w.Code != 200 || strings.Contains(w.Body.String(), "OLD-SECRET") || strings.Contains(w.Body.String(), "RT-KEEP") ||
		!strings.Contains(w.Body.String(), `value="cid"`) {
		t.Fatalf("edit form: %d %s", w.Code, w.Body)
	}
	w = do(f.owner, "POST", "/sources/edit", form(map[string]string{"account": "gcal:work", "rev": editRev(t, f, hdr, "gcal:work"), "client_id": "cid2", "client_secret": ""}), hdr)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("edit save: %d %s", w.Code, w.Body)
	}
	m := storedCreds(t, f, "gcal:work")
	if m["client_id"] != "cid2" || m["client_secret"] != "OLD-SECRET" || m["refresh_token"] != "RT-KEEP" {
		t.Fatalf("after edit %v", m)
	}
}

func TestNewGoogleAccountGoesToConnect(t *testing.T) {
	f, hdr := newSourcesFixture(t)
	w := do(f.owner, "POST", "/sources/new", form(map[string]string{"type": "gcal", "label": "work",
		"client_id": "cid", "client_secret": "cs"}), hdr)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/oauth/google/start?account=gcal%3Awork" {
		t.Fatalf("redirect %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestNumberFieldsAndLabels(t *testing.T) {
	f, hdr := newSourcesFixture(t)
	if w := do(f.owner, "POST", "/sources/new", form(map[string]string{"type": "telegram", "label": "me", "owner_id": "12ab", "skip_test": "on"}), hdr); !strings.Contains(w.Body.String(), "a whole number") {
		t.Fatal("non-number accepted")
	}
	if w := do(f.owner, "POST", "/sources/new", form(map[string]string{"type": "telegram", "label": "bad label!", "owner_id": "12"}), hdr); !strings.Contains(w.Body.String(), "letters, digits") {
		t.Fatal("bad label accepted")
	}
	do(f.owner, "POST", "/sources/new", form(map[string]string{"type": "telegram", "label": "me", "owner_id": "4242"}), hdr)
	if m := storedCreds(t, f, "telegram:me"); m["owner_id"] != float64(4242) {
		t.Fatalf("owner_id %v", m["owner_id"])
	}
}

func TestRemoveSourceNeedsTypedConfirmation(t *testing.T) {
	f, hdr := newSourcesFixture(t)
	ctx := context.Background()
	_ = f.st.SetCreds(ctx, "imap:mailbox", []byte(`{}`))
	do(f.owner, "POST", "/sources/purge", form(map[string]string{"account": "imap:mailbox", "confirm": "imap:mail"}), hdr)
	if _, err := f.st.Account(ctx, "imap:mailbox"); err != nil {
		t.Fatal("removed without matching confirmation")
	}
	w := do(f.owner, "POST", "/sources/purge", form(map[string]string{"account": "imap:mailbox", "confirm": "imap:mailbox"}), hdr)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("purge: %d", w.Code)
	}
	if _, err := f.st.Account(ctx, "imap:mailbox"); err == nil {
		t.Fatal("account survived")
	}
}

func TestSecretsAreStoredExactly(t *testing.T) {
	f, hdr := newSourcesFixture(t)
	do(f.owner, "POST", "/sources/new", form(map[string]string{"type": "imap", "label": "mailbox",
		"host": "h:993", "username": " me@example.org ", "password": "  pass with spaces  "}), hdr)
	m := storedCreds(t, f, "imap:mailbox")
	if m["password"] != "  pass with spaces  " || m["username"] != "me@example.org" {
		t.Fatalf("creds %q %q", m["password"], m["username"])
	}
}

// A save based on credentials that changed meanwhile (an OAuth callback, a
// second tab) is refused instead of restoring the older values.
func TestEditRefusesWhenCredsChangedMeanwhile(t *testing.T) {
	f, hdr := newSourcesFixture(t)
	ctx := context.Background()
	_ = f.st.SetCreds(ctx, "imap:mailbox", []byte(`{"host":"h:993","username":"u","password":"old"}`))
	checkHook := func(context.Context, []byte) error {
		return f.st.SetCreds(ctx, "imap:mailbox", []byte(`{"host":"h:993","username":"u","password":"NEWER"}`))
	}
	types := sourceTypes()
	types[0].Check = checkHook
	f.srv.cfg.SourceTypes = types
	rev := editRev(t, f, hdr, "imap:mailbox")
	w := do(f.owner, "POST", "/sources/edit", form(map[string]string{"account": "imap:mailbox", "rev": rev, "host": "h:993", "username": "u2", "password": ""}), hdr)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "changed while you were editing") {
		t.Fatalf("conflict: %d %s", w.Code, w.Body)
	}
	if m := storedCreds(t, f, "imap:mailbox"); m["password"] != "NEWER" || m["username"] != "u" {
		t.Fatalf("newer creds overwritten: %v", m)
	}
}

// Tab A opens Edit, tab B saves newer credentials, tab A submits: refused.
func TestStaleEditFormIsRefused(t *testing.T) {
	f, hdr := newSourcesFixture(t)
	ctx := context.Background()
	_ = f.st.SetCreds(ctx, "gcal:work", []byte(`{"client_id":"cid","client_secret":"old"}`))
	page := do(f.owner, "GET", "/sources/edit?account=gcal:work", nil, hdr).Body.String()
	i := strings.Index(page, `name="rev" value="`)
	if i < 0 {
		t.Fatal("edit form has no revision")
	}
	rev := page[i+len(`name="rev" value="`):]
	rev = rev[:strings.IndexByte(rev, '"')]
	if strings.Contains(rev, "old") || len(rev) < 32 {
		t.Fatalf("revision %q", rev)
	}
	_ = f.st.SetCreds(ctx, "gcal:work", []byte(`{"client_id":"cid","client_secret":"from-tab-b"}`))
	w := do(f.owner, "POST", "/sources/edit", form(map[string]string{"account": "gcal:work", "rev": rev,
		"client_id": "cid", "client_secret": "from-tab-a"}), hdr)
	if !strings.Contains(w.Body.String(), "changed while you were editing") {
		t.Fatalf("stale form saved: %d", w.Code)
	}
	if m := storedCreds(t, f, "gcal:work"); m["client_secret"] != "from-tab-b" {
		t.Fatalf("tab B's secret lost: %v", m)
	}
	if w := do(f.owner, "POST", "/sources/edit", form(map[string]string{"account": "gcal:work", "client_id": "cid", "client_secret": "x"}), hdr); !strings.Contains(w.Body.String(), "changed while you were editing") {
		t.Fatal("edit without a revision accepted")
	}
}

// editRev opens the edit form and returns its revision, as a browser would submit it.
func editRev(t *testing.T, f *fixture, hdr map[string]string, id string) string {
	t.Helper()
	page := do(f.owner, "GET", "/sources/edit?account="+id, nil, hdr).Body.String()
	i := strings.Index(page, `name="rev" value="`)
	if i < 0 {
		t.Fatal("edit form has no revision")
	}
	rev := page[i+len(`name="rev" value="`):]
	return rev[:strings.IndexByte(rev, '"')]
}
