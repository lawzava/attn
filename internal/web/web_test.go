package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/lawzava/attn/internal/busy"
	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/seal"
	"github.com/lawzava/attn/internal/store"
)

const (
	rpID   = "attn.example.org"
	origin = "https://attn.example.org:9443"
	owner  = "owner@example.com"
)

var now = time.Date(2026, 10, 27, 9, 0, 0, 0, time.UTC)

type fixture struct {
	srv      *Server
	st       *store.Store
	owner    http.Handler
	internal http.Handler
}

func newFixture(t *testing.T, mutate ...func(*Config)) *fixture {
	t.Helper()
	s, _ := seal.New(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32)))
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"), s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := Config{
		RPID: rpID, Origin: origin, TailscaleLogin: owner, OwnerName: "Alex", OwnerCounts: true,
		HouseholdMax: 5, Loc: time.UTC, Now: func() time.Time { return now },
		Sealer: s,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	srv, err := New(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	ingest := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	return &fixture{srv: srv, st: st, owner: srv.OwnerHandler(), internal: srv.InternalHandler(ingest)}
}

func do(h http.Handler, method, path string, body io.Reader, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, body)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func (f *fixture) session(t *testing.T) string {
	t.Helper()
	tok, err := f.st.CreateToken(context.Background(), "owner", store.ScopeSession, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func ownerHdr(session string) map[string]string {
	h := map[string]string{"Tailscale-User-Login": owner}
	if session != "" {
		h["Cookie"] = sessionCookie + "=" + session
	}
	return h
}

func raise(t *testing.T, st *store.Store, delivery, actor, summary, link string, sev model.Severity) int64 {
	t.Helper()
	o := model.Observation{Source: "slack", AccountID: "slack:acme", DeliveryID: delivery, ObjectID: delivery,
		OccurredAt: now, SourceState: model.StateNew, Actor: actor, Summary: summary, Link: link}
	r, err := st.Apply(context.Background(), o, model.Decision{Action: model.Raise, Kind: model.KindDM, Severity: sev, Reason: "Slack DM · acme"}, now)
	if err != nil {
		t.Fatal(err)
	}
	return r.ItemID
}

func TestOwnerUIRequiresSessionAndTailscaleOwner(t *testing.T) {
	f := newFixture(t)
	if w := do(f.owner, "GET", "/", nil, ownerHdr("")); w.Code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", w.Code)
	}
	if w := do(f.owner, "GET", "/", nil, map[string]string{"Cookie": sessionCookie + "=" + f.session(t)}); w.Code != http.StatusForbidden {
		t.Fatalf("no tailscale login: %d", w.Code)
	}
	if w := do(f.owner, "GET", "/", nil, map[string]string{"Tailscale-User-Login": "partner@example.com", "Cookie": sessionCookie + "=" + f.session(t)}); w.Code != http.StatusForbidden {
		t.Fatalf("partner login: %d", w.Code)
	}
	if w := do(f.owner, "GET", "/", nil, ownerHdr("attn_forged")); w.Code != http.StatusUnauthorized {
		t.Fatalf("forged session: %d", w.Code)
	}
	if w := do(f.owner, "GET", "/", nil, ownerHdr(f.session(t))); w.Code != http.StatusOK {
		t.Fatalf("valid session: %d", w.Code)
	}
	// Without a configured Tailscale login only the session counts.
	g := newFixture(t, func(c *Config) { c.TailscaleLogin = "" })
	if w := do(g.owner, "GET", "/", nil, map[string]string{"Cookie": sessionCookie + "=" + g.session(t)}); w.Code != http.StatusOK {
		t.Fatalf("no tailscale config: %d", w.Code)
	}
}

func TestHouseholdTokenGets403EverywhereElse(t *testing.T) {
	f := newFixture(t)
	tok, _ := f.st.CreateToken(context.Background(), "household-display", store.ScopeHousehold, 0, now)
	bearer := map[string]string{"Authorization": "Bearer " + tok, "Tailscale-User-Login": owner}

	if w := do(f.internal, "GET", "/v1/household", nil, bearer); w.Code != http.StatusOK {
		t.Fatalf("household feed: %d %s", w.Code, w.Body)
	}
	for _, c := range []struct {
		h      http.Handler
		method string
		path   string
	}{
		{f.owner, "GET", "/"}, {f.owner, "GET", "/sources"}, {f.owner, "POST", "/items/1/ack"},
		{f.owner, "GET", "/login"}, {f.owner, "GET", "/static/app.css"},
		{f.internal, "GET", "/health"}, {f.internal, "POST", "/in/vps"}, {f.internal, "POST", "/v1/household"},
		{f.internal, "GET", "/v1/household/x"}, {f.internal, "GET", "/"},
	} {
		if w := do(c.h, c.method, c.path, nil, bearer); w.Code != http.StatusForbidden {
			t.Errorf("%s %s with household token: %d", c.method, c.path, w.Code)
		}
	}
	// A session token is not a bearer token for the feed.
	if w := do(f.internal, "GET", "/v1/household", nil, map[string]string{"Authorization": "Bearer " + f.session(t)}); w.Code != http.StatusForbidden {
		t.Fatalf("session as bearer: %d", w.Code)
	}
	if w := do(f.internal, "GET", "/v1/household", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := do(f.internal, "GET", "/v1/household", nil, map[string]string{"Authorization": "Bearer attn_nope"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", w.Code)
	}
}

// privateFixture fills the store with private items whose every field carries
// a marker, plus one household item.
func privateFixture(t *testing.T, st *store.Store) (markers []string, sharedID int64) {
	t.Helper()
	markers = []string{"PRIV-ACTOR-Casey", "PRIV-SUMMARY-salary review", "https://acme.slack.com/PRIV-LINK", "Slack DM · acme"}
	raise(t, st, "1", markers[0], markers[1], markers[2], model.Urgent)
	raise(t, st, "2", "PRIV-ACTOR-2", "PRIV-SUMMARY-2", "", model.Attention)
	sharedID = raise(t, st, "3", "PRIV-ACTOR-3", "PRIV-SUMMARY-3", "https://acme.slack.com/PRIV-3", model.Attention)
	if err := st.Share(context.Background(), sharedID, "Alex has a call at 11", now); err != nil {
		t.Fatal(err)
	}
	return append(markers, "PRIV-ACTOR-2", "PRIV-SUMMARY-2", "PRIV-ACTOR-3", "PRIV-SUMMARY-3", "PRIV-3", "acme"), sharedID
}

func TestHouseholdProjectionLeaksNothingPrivate(t *testing.T) {
	f := newFixture(t)
	markers, sharedID := privateFixture(t, f.st)
	tok, _ := f.st.CreateToken(context.Background(), "household-display", store.ScopeHousehold, 0, now)
	w := do(f.internal, "GET", "/v1/household", nil, map[string]string{"Authorization": "Bearer " + tok})
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	body := w.Body.String()
	for _, m := range markers {
		if strings.Contains(body, m) {
			t.Errorf("household feed leaks %q", m)
		}
	}
	var feed map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &feed); err != nil {
		t.Fatal(err)
	}
	if got := keys(feed); strings.Join(got, ",") != "expires_at,generated_at,health,items,owner" {
		t.Fatalf("top-level keys %v", got)
	}
	items := feed["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items %v", items)
	}
	it := items[0].(map[string]any)
	if got := keys(it); strings.Join(got, ",") != "id,kind,severity,since,text" {
		t.Fatalf("item keys %v", got)
	}
	if it["text"] != "Alex has a call at 11" || it["id"].(float64) != float64(sharedID) {
		t.Fatalf("item %v", it)
	}
	ownerPart := feed["owner"].(map[string]any)
	if ownerPart["name"] != "Alex" || ownerPart["urgent"].(float64) != 1 || ownerPart["attention"].(float64) != 2 {
		t.Fatalf("owner %v", ownerPart)
	}
	if got := keys(ownerPart); strings.Join(got, ",") != "attention,name,urgent" {
		t.Fatalf("owner keys %v", got)
	}

	// With owner_counts off the owner block disappears.
	g := newFixture(t, func(c *Config) { c.OwnerCounts = false })
	privateFixture(t, g.st)
	tok, _ = g.st.CreateToken(context.Background(), "household-display", store.ScopeHousehold, 0, now)
	w = do(g.internal, "GET", "/v1/household", nil, map[string]string{"Authorization": "Bearer " + tok})
	feed = map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &feed)
	if _, ok := feed["owner"]; ok {
		t.Fatal("owner counts present with owner_counts off")
	}
}

func TestHouseholdClockBeforeSweep(t *testing.T) {
	at := now
	f := newFixture(t, func(c *Config) { c.Now = func() time.Time { return at } })
	ctx := context.Background()
	id := raise(t, f.st, "1", "", "wake", "", model.Attention)
	if err := f.st.Snooze(ctx, id, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	wait := raise(t, f.st, "2", "", "wait", "", model.Attention)
	if err := f.st.Ack(ctx, wait, now); err != nil {
		t.Fatal(err)
	}
	o := model.Observation{Source: "vps", AccountID: "vps:dev", DeliveryID: "3", ObjectID: "3", OccurredAt: now, SourceState: model.StateNew}
	r, err := f.st.Apply(ctx, o, model.Decision{Action: model.Raise, Kind: model.KindVPSAlert, Severity: model.Urgent, Reason: "VPS alert · dev", ExpiresAt: now.Add(time.Hour)}, now)
	if err != nil {
		t.Fatal(err)
	}
	for item, note := range map[int64]string{id: "wake", wait: "wait", r.ItemID: "expire"} {
		if err := f.st.Share(ctx, item, note, now); err != nil {
			t.Fatal(err)
		}
	}
	body := do(f.owner, "GET", "/", nil, ownerHdr(f.session(t))).Body.String()
	if !strings.Contains(body, `class="source">VPS alert · dev`) {
		t.Error("VPS label missing or duplicated")
	}
	tok, err := f.st.CreateToken(ctx, "screen", store.ScopeHousehold, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		offset            time.Duration
		note              string
		urgent, attention int
	}{{0, "expire", 1, 0}, {time.Hour, "wake", 0, 1}} {
		at = now.Add(tc.offset)
		w := do(f.internal, "GET", "/v1/household", nil, map[string]string{"Authorization": "Bearer " + tok})
		var feed householdFeed
		if err := json.Unmarshal(w.Body.Bytes(), &feed); err != nil {
			t.Fatal(err)
		}
		notes := make(map[string]bool)
		for _, item := range feed.Items {
			notes[item.Text] = true
		}
		if len(feed.Items) != 2 || !notes["wait"] || !notes[tc.note] ||
			feed.Owner == nil || feed.Owner.Urgent != tc.urgent || feed.Owner.Attention != tc.attention {
			t.Errorf("offset %v: %s", tc.offset, w.Body)
		}
	}
}

func TestHouseholdHealthNamesSourceKindsOnly(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Health = func(context.Context) (bool, []string) { return false, []string{"mail"} }
	})
	tok, _ := f.st.CreateToken(context.Background(), "household-display", store.ScopeHousehold, 0, now)
	w := do(f.internal, "GET", "/v1/household", nil, map[string]string{"Authorization": "Bearer " + tok})
	if !strings.Contains(w.Body.String(), `"health":{"ok":false,"stale":["mail"]}`) {
		t.Fatalf("health: %s", w.Body)
	}
	for _, path := range []string{"/", "/sources", "/sharing"} {
		body := do(f.owner, "GET", path, nil, ownerHdr(f.session(t))).Body.String()
		if !strings.Contains(body, "which source kinds are stale") {
			t.Errorf("%s does not disclose stale source kinds", path)
		}
	}
}

func keys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestHostileContentIsEscaped(t *testing.T) {
	f := newFixture(t)
	raise(t, f.st, "x1", `"><img src=x onerror=alert(1)>`, `<script>alert("s")</script> & </textarea>`, "javascript:alert(1)", model.Urgent)
	raise(t, f.st, "x2", "Casey", "fine", "slack://channel?team=T1&id=C1", model.Attention)
	raise(t, f.st, "x3", "Casey", "fine", "data:text/html,<b>x</b>", model.Attention)
	w := do(f.owner, "GET", "/", nil, ownerHdr(f.session(t)))
	body := w.Body.String()
	for _, bad := range []string{"<script>alert", "<img src=x", "javascript:", "data:text/html", "</textarea>"} {
		if strings.Contains(body, bad) {
			t.Errorf("inbox contains %q", bad)
		}
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Error("summary not rendered escaped")
	}
	if !strings.Contains(body, `href="slack://channel?team=T1&amp;id=C1"`) {
		t.Error("allowlisted slack link missing")
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("CSP %q", csp)
	}
	// Every href on the page is relative or allowlisted.
	for _, m := range regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		h := m[1]
		if !(strings.HasPrefix(h, "/") || strings.HasPrefix(h, "https://") || strings.HasPrefix(h, "slack://") || strings.HasPrefix(h, "mailto:")) {
			t.Errorf("unsafe href %q", h)
		}
	}
}

func TestActionsNeedSameOriginAndChangeState(t *testing.T) {
	f := newFixture(t)
	id := raise(t, f.st, "1", "Casey", "hi", "", model.Attention)
	path := "/items/" + itoa(id) + "/ack"
	hdr := ownerHdr(f.session(t))
	hdr["Content-Type"] = "application/x-www-form-urlencoded"
	if w := do(f.owner, "POST", path, nil, hdr); w.Code != http.StatusForbidden {
		t.Fatalf("POST without Origin: %d", w.Code)
	}
	hdr["Origin"] = "https://evil.example"
	if w := do(f.owner, "POST", path, nil, hdr); w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST: %d", w.Code)
	}
	hdr["Origin"] = origin
	if w := do(f.owner, "POST", path, nil, hdr); w.Code != http.StatusSeeOther {
		t.Fatalf("same-origin POST: %d %s", w.Code, w.Body)
	}
	it, _ := f.st.Item(context.Background(), id)
	if it.State != model.ItemAcked {
		t.Fatalf("state %s", it.State)
	}
	w := do(f.owner, "POST", "/items/"+itoa(id)+"/snooze", strings.NewReader("for=1h"), hdr)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("snooze: %d", w.Code)
	}
	it, _ = f.st.Item(context.Background(), id)
	if it.State != model.ItemSnoozed || !it.SnoozedUntil.Equal(now.Add(time.Hour)) {
		t.Fatalf("after snooze: %s %v", it.State, it.SnoozedUntil)
	}
	w = do(f.owner, "POST", "/items/"+itoa(id)+"/share", strings.NewReader("text=Busy+until+noon"), hdr)
	it, _ = f.st.Item(context.Background(), id)
	if w.Code != http.StatusSeeOther || it.Visibility != model.Household || it.HouseholdText != "Busy until noon" {
		t.Fatalf("share: %d %+v", w.Code, it)
	}
}

func TestReturnFromLater(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	id := raise(t, f.st, "1", "Casey", "Call back", "", model.Attention)
	path := "/items/" + itoa(id) + "/return"
	hdr := ownerHdr(f.session(t))
	hdr["Content-Type"] = "application/x-www-form-urlencoded"
	if err := f.st.Ack(ctx, id, now); err != nil {
		t.Fatal(err)
	}
	if w := do(f.owner, "GET", path, nil, hdr); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET return: %d", w.Code)
	}
	if w := do(f.owner, "POST", path, nil, hdr); w.Code != 403 {
		t.Fatalf("no origin: %d", w.Code)
	}
	hdr["Origin"] = origin
	if w := do(f.owner, "POST", path, nil, map[string]string{"Origin": origin, "Tailscale-User-Login": owner}); w.Code != 401 {
		t.Fatalf("no session: %d", w.Code)
	}
	for _, action := range []string{"ack", "snooze"} {
		if action == "snooze" {
			if err := f.st.Snooze(ctx, id, now.Add(time.Hour), now); err != nil {
				t.Fatal(err)
			}
		}
		if !strings.Contains(do(f.owner, "GET", "/?view=parked", nil, hdr).Body.String(), path) {
			t.Errorf("missing return after %s", action)
		}
		w := do(f.owner, "POST", path, strings.NewReader("view=parked&priority=attention"), hdr)
		it, err := f.st.Item(ctx, id)
		if w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "priority=attention") || err != nil || it.State != model.ItemOpen || !it.SnoozedUntil.IsZero() {
			t.Errorf("return after %s: %d %v %s", action, w.Code, err, it.State)
		}
	}
	for _, state := range []string{model.ItemOpen, model.ItemResolved} {
		if state == model.ItemResolved {
			if err := f.st.Dismiss(ctx, id, now); err != nil {
				t.Fatal(err)
			}
		}
		w := do(f.owner, "POST", path, nil, hdr)
		it, err := f.st.Item(ctx, id)
		if err != nil || it.State != state || !strings.Contains(w.Header().Get("Location"), "err=1") {
			t.Errorf("stale return: %s %d %v", it.State, w.Code, err)
		}
	}
}

func TestPriorityBeforeHistoryLimit(t *testing.T) {
	f := newFixture(t)
	for i := 0; i <= 50; i++ {
		sev, text := model.FYI, "low priority"
		if i == 0 {
			sev, text = model.Urgent, "urgent history"
		}
		id := raise(t, f.st, strconv.Itoa(i), "", text, "", sev)
		if err := f.st.Dismiss(context.Background(), id, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	body := do(f.owner, "GET", "/?view=resolved&priority=urgent", nil, ownerHdr(f.session(t))).Body.String()
	if !strings.Contains(body, "urgent history") || strings.Contains(body, "low priority") {
		t.Fatal("filter must run before the Done limit")
	}
}

func TestSessionCookieAttributes(t *testing.T) {
	f := newFixture(t)
	w := httptest.NewRecorder()
	f.srv.startSession(w, httptest.NewRequest("POST", "/", nil))
	c := w.Result().Cookies()
	if len(c) != 1 || c[0].Name != sessionCookie || !c[0].HttpOnly || !c[0].Secure || c[0].SameSite != http.SameSiteStrictMode || c[0].Path != "/" || c[0].Domain != "" {
		t.Fatalf("cookie %+v", c)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// softKey is a software passkey for driving the WebAuthn ceremonies.
type softKey struct {
	priv   *ecdsa.PrivateKey
	id     []byte
	userID []byte
	count  uint32
	// zeroCounter models synced passkeys (iCloud, Google), which always report 0.
	zeroCounter bool
}

func newSoftKey(t *testing.T) *softKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &softKey{priv: k, id: id}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (k *softKey) authData(t *testing.T, flags byte, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, h[:]...)
	out = append(out, flags)
	if !k.zeroCounter {
		k.count++
	}
	out = binary.BigEndian.AppendUint32(out, k.count)
	if attested {
		out = append(out, make([]byte, 16)...) // aaguid
		out = binary.BigEndian.AppendUint16(out, uint16(len(k.id)))
		out = append(out, k.id...)
		pt, err := k.priv.PublicKey.Bytes() // 0x04 || X || Y
		if err != nil {
			t.Fatal(err)
		}
		pub, err := webauthncbor.Marshal(map[int]any{
			1: 2, 3: int(webauthncose.AlgES256), -1: 1, -2: pt[1:33], -3: pt[33:65],
		})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pub...)
	}
	return out
}

func clientData(typ, challenge, org string) []byte {
	b, _ := json.Marshal(map[string]string{"type": typ, "challenge": challenge, "origin": org})
	return b
}

// register answers a creation challenge.
func (k *softKey) register(t *testing.T, options []byte, org string) []byte {
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &opts); err != nil {
		t.Fatalf("creation options: %v: %s", err, options)
	}
	k.userID, _ = base64.RawURLEncoding.DecodeString(opts.PublicKey.User.ID)
	ad := k.authData(t, 0x01|0x04|0x40, true)
	att, _ := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	body, _ := json.Marshal(map[string]any{
		"id": b64(k.id), "rawId": b64(k.id), "type": "public-key",
		"response": map[string]string{
			"clientDataJSON":    b64(clientData("webauthn.create", opts.PublicKey.Challenge, org)),
			"attestationObject": b64(att),
		},
	})
	return body
}

// assert answers a request challenge.
func (k *softKey) assert(t *testing.T, options []byte, org string) []byte {
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &opts); err != nil {
		t.Fatalf("request options: %v", err)
	}
	ad := k.authData(t, 0x01|0x04, false)
	cd := clientData("webauthn.get", opts.PublicKey.Challenge, org)
	ch := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64(k.id), "rawId": b64(k.id), "type": "public-key",
		"response": map[string]string{
			"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig), "userHandle": b64(k.userID),
		},
	})
	return body
}

// browser keeps cookies across requests to the owner handler.
type browser struct {
	h       http.Handler
	cookies map[string]string
}

func (b *browser) post(t *testing.T, path string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, bytes.NewReader(body))
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Tailscale-User-Login", owner)
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, req)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	return w
}

func (b *browser) get(path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("Tailscale-User-Login", owner)
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, req)
	return w
}

func TestPasskeyEnrollAndLogin(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	code, _ := f.st.CreateToken(ctx, "owner", store.ScopeEnroll, 15*time.Minute, now)
	key := newSoftKey(t)
	b := &browser{h: f.owner, cookies: map[string]string{}}

	if w := b.post(t, "/auth/enroll/begin", []byte(`{"code":"attn_wrong"}`)); w.Code != http.StatusUnauthorized {
		t.Fatalf("enroll with wrong code: %d", w.Code)
	}
	w := b.post(t, "/auth/enroll/begin", []byte(`{"code":"`+code+`"}`))
	if w.Code != http.StatusOK {
		t.Fatalf("enroll begin: %d %s", w.Code, w.Body)
	}
	w = b.post(t, "/auth/enroll/finish", key.register(t, w.Body.Bytes(), origin))
	if w.Code != http.StatusOK {
		t.Fatalf("enroll finish: %d %s", w.Code, w.Body)
	}
	if b.get("/").Code != http.StatusOK {
		t.Fatal("no session after enrollment")
	}
	// The code is spent.
	if w := b.post(t, "/auth/enroll/begin", []byte(`{"code":"`+code+`"}`)); w.Code != http.StatusUnauthorized {
		t.Fatalf("code reuse: %d", w.Code)
	}

	// Log out, then log in with the passkey.
	b.post(t, "/logout", nil)
	if b.get("/").Code != http.StatusUnauthorized {
		t.Fatal("session survived logout")
	}
	w = b.post(t, "/auth/login/begin", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("login begin: %d", w.Code)
	}
	w = b.post(t, "/auth/login/finish", key.assert(t, w.Body.Bytes(), origin))
	if w.Code != http.StatusOK {
		t.Fatalf("login finish: %d %s", w.Code, w.Body)
	}
	if b.get("/").Code != http.StatusOK {
		t.Fatal("no session after login")
	}

	// A key that was never enrolled cannot log in.
	b2 := &browser{h: f.owner, cookies: map[string]string{}}
	stranger := newSoftKey(t)
	stranger.userID = key.userID
	w = b2.post(t, "/auth/login/begin", nil)
	if w = b2.post(t, "/auth/login/finish", stranger.assert(t, w.Body.Bytes(), origin)); w.Code != http.StatusUnauthorized {
		t.Fatalf("stranger login: %d", w.Code)
	}
	// A response made for another origin is refused.
	b3 := &browser{h: f.owner, cookies: map[string]string{}}
	w = b3.post(t, "/auth/login/begin", nil)
	if w = b3.post(t, "/auth/login/finish", key.assert(t, w.Body.Bytes(), "https://evil.example")); w.Code != http.StatusUnauthorized {
		t.Fatalf("phished login: %d", w.Code)
	}
	// A ceremony cannot be finished twice.
	w = b.post(t, "/auth/login/begin", nil)
	opts := w.Body.Bytes()
	b.post(t, "/auth/login/finish", key.assert(t, opts, origin))
	if w := b.post(t, "/auth/login/finish", key.assert(t, opts, origin)); w.Code != http.StatusUnauthorized {
		t.Fatalf("ceremony replay: %d", w.Code)
	}
}

func TestHealthIsMinimal(t *testing.T) {
	f := newFixture(t)
	w := do(f.internal, "GET", "/health", nil, nil)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"status":"ok"}` {
		t.Fatalf("health: %d %s", w.Code, w.Body)
	}
}

func TestHouseholdTokenIsNotASessionCookie(t *testing.T) {
	f := newFixture(t)
	tok, _ := f.st.CreateToken(context.Background(), "household-display", store.ScopeHousehold, 0, now)
	if w := do(f.owner, "GET", "/", nil, ownerHdr(tok)); w.Code != http.StatusUnauthorized {
		t.Fatalf("household token as session cookie: %d", w.Code)
	}
}

func TestCeremoniesAreBoundedAndRateLimited(t *testing.T) {
	f := newFixture(t)
	hdr := map[string]string{"Origin": origin, "Tailscale-User-Login": owner}
	limited := false
	for i := 0; i < 200; i++ {
		w := do(f.owner, "POST", "/auth/login/begin", nil, hdr)
		if w.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("200 ceremony starts were all accepted")
	}
}

func TestShareFormSaysWhatTheHouseholdSees(t *testing.T) {
	f := newFixture(t)
	raise(t, f.st, "1", "Casey", "hi", "", model.Attention)
	body := do(f.owner, "GET", "/", nil, ownerHdr(f.session(t))).Body.String()
	if strings.Contains(body, "nothing else is shared") || !strings.Contains(body, "type, urgency and when it arrived") {
		t.Fatal("share form misstates what the household feed carries")
	}
}

func newPublicFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, func(c *Config) {
		c.TailscaleLogin = ""
		c.PublicIngest = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ingest " + r.URL.Path))
		})
	})
	return f
}

func TestPublicListenerCarriesOnlyTheConfiguredIngest(t *testing.T) {
	f := newPublicFixture(t)
	// Producers post without an Origin header and without a session.
	if w := do(f.owner, "POST", "/in/vps", strings.NewReader("{}"), nil); w.Code != http.StatusOK || w.Body.String() != "ingest /in/vps" {
		t.Fatalf("public ingest: %d %s", w.Code, w.Body)
	}
	// Internal-only routes do not exist on the public listener.
	for _, p := range []string{"/v1/household", "/health"} {
		if w := do(f.owner, "GET", p, nil, nil); w.Code != http.StatusNotFound {
			t.Errorf("GET %s on the public listener: %d", p, w.Code)
		}
	}
	// A household token is still refused there.
	tok, _ := f.st.CreateToken(context.Background(), "household-display", store.ScopeHousehold, 0, now)
	if w := do(f.owner, "POST", "/in/vps", nil, map[string]string{"Authorization": "Bearer " + tok}); w.Code != http.StatusForbidden {
		t.Fatalf("household token on public ingest: %d", w.Code)
	}
	// The UI still needs a session; no Tailscale header is expected.
	if w := do(f.owner, "GET", "/", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("UI without session: %d", w.Code)
	}
	if w := do(f.owner, "GET", "/", nil, map[string]string{"Cookie": sessionCookie + "=" + f.session(t)}); w.Code != http.StatusOK {
		t.Fatalf("UI with session: %d", w.Code)
	}
	// Without PublicIngest, /in/ is not served on the owner listener.
	g := newFixture(t)
	if w := do(g.owner, "POST", "/in/vps", nil, map[string]string{"Tailscale-User-Login": owner, "Origin": origin}); w.Code != http.StatusNotFound {
		t.Fatalf("ingest on owner listener without PublicIngest: %d", w.Code)
	}
}

func TestOwnerListenerSendsHSTS(t *testing.T) {
	f := newPublicFixture(t)
	w := do(f.owner, "GET", "/login", nil, nil)
	if !strings.Contains(w.Header().Get("Strict-Transport-Security"), "max-age=") || w.Header().Get("X-Robots-Tag") == "" {
		t.Fatalf("headers %v", w.Header())
	}
}

func TestCeremonyLimitIsPerClient(t *testing.T) {
	f := newPublicFixture(t)
	from := func(ip string) int {
		req := httptest.NewRequest("POST", "/auth/login/begin", nil)
		req.RemoteAddr = "10.0.1.5:1234"
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		f.owner.ServeHTTP(w, req)
		return w.Code
	}
	limited := false
	for i := 0; i < 100; i++ {
		if from("198.51.100.66") == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("one client was never limited")
	}
	if c := from("203.0.113.10"); c != http.StatusOK {
		t.Fatalf("another client was locked out by the first: %d", c)
	}
}

// Strangers starting many ceremonies from many addresses cannot push the
// owner's sign-in out: ceremony state lives in the owner's own cookie.
func TestCeremonyFloodCannotEvictTheOwnersLogin(t *testing.T) {
	f := newPublicFixture(t)
	ctx := context.Background()
	code, _ := f.st.CreateToken(ctx, "owner", store.ScopeEnroll, 15*time.Minute, now)
	key := newSoftKey(t)
	b := &browser{h: f.owner, cookies: map[string]string{}}
	w := b.post(t, "/auth/enroll/begin", []byte(`{"code":"`+code+`"}`))
	b.post(t, "/auth/enroll/finish", key.register(t, w.Body.Bytes(), origin))
	b.post(t, "/logout", nil)

	w = b.post(t, "/auth/login/begin", nil)
	opts := w.Body.Bytes()
	for i := 0; i < 2000; i++ {
		req := httptest.NewRequest("POST", "/auth/login/begin", nil)
		req.RemoteAddr = "10.0.1.5:1234"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.%d.%d", i/250, i%250))
		req.Header.Set("Origin", origin)
		f.owner.ServeHTTP(httptest.NewRecorder(), req)
	}
	if w := b.post(t, "/auth/login/finish", key.assert(t, opts, origin)); w.Code != http.StatusOK {
		t.Fatalf("owner login after a flood: %d %s", w.Code, w.Body)
	}
}

func TestCeremonyCookieIsSealed(t *testing.T) {
	f := newPublicFixture(t)
	w := do(f.owner, "POST", "/auth/login/begin", nil, map[string]string{"Origin": origin})
	var c *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == ceremonyCookie {
			c = k
		}
	}
	if c == nil {
		t.Fatal("no ceremony cookie")
	}
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &opts)
	if strings.Contains(c.Value, opts.PublicKey.Challenge) || len(c.Value) < 40 {
		t.Fatal("ceremony cookie is not sealed")
	}
	// A tampered cookie is refused.
	tampered := c.Value[:len(c.Value)-2] + "AA"
	w = do(f.owner, "POST", "/auth/login/finish", strings.NewReader("{}"), map[string]string{"Origin": origin, "Cookie": ceremonyCookie + "=" + tampered})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("tampered ceremony: %d", w.Code)
	}
}

// An attacker who captured the ceremony cookie and the passkey response
// cannot use them a second time.
func TestCapturedCeremonyCannotBeReplayed(t *testing.T) {
	f := newPublicFixture(t)
	ctx := context.Background()
	code, _ := f.st.CreateToken(ctx, "owner", store.ScopeEnroll, 15*time.Minute, now)
	key := newSoftKey(t)
	key.zeroCounter = true
	b := &browser{h: f.owner, cookies: map[string]string{}}
	w := b.post(t, "/auth/enroll/begin", []byte(`{"code":"`+code+`"}`))
	b.post(t, "/auth/enroll/finish", key.register(t, w.Body.Bytes(), origin))

	w = b.post(t, "/auth/login/begin", nil)
	captured := b.cookies[ceremonyCookie]
	response := key.assert(t, w.Body.Bytes(), origin)
	if w := b.post(t, "/auth/login/finish", response); w.Code != http.StatusOK {
		t.Fatalf("first finish: %d", w.Code)
	}
	attacker := &browser{h: f.owner, cookies: map[string]string{ceremonyCookie: captured}}
	if w := attacker.post(t, "/auth/login/finish", response); w.Code != http.StatusUnauthorized {
		t.Fatalf("replayed ceremony: %d", w.Code)
	}
}

func TestSpendRefusesAnExpiredChallenge(t *testing.T) {
	f := newPublicFixture(t)
	c := ceremony{Kind: "login", Expires: now.Add(-time.Second)}
	c.Data.Challenge = "ch-expired"
	if f.srv.spend(c) {
		t.Fatal("an expired challenge was spent")
	}
	c.Expires = now.Add(time.Minute)
	c.Data.Challenge = "ch-live"
	if !f.srv.spend(c) || f.srv.spend(c) {
		t.Fatal("a live challenge must spend exactly once")
	}
}

// After a restart the in-memory spent set is empty, so ceremonies from the
// previous process must not be accepted at all.
func TestCeremonyFromAnotherProcessIsRefused(t *testing.T) {
	f := newPublicFixture(t)
	w := do(f.owner, "POST", "/auth/login/begin", nil, map[string]string{"Origin": origin})
	var cookie string
	for _, k := range w.Result().Cookies() {
		if k.Name == ceremonyCookie {
			cookie = k.Value
		}
	}
	restarted, err := New(f.srv.cfg, f.st)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/auth/login/finish", nil)
	r.AddCookie(&http.Cookie{Name: ceremonyCookie, Value: cookie})
	if _, err := restarted.takeCeremony(httptest.NewRecorder(), r, "login"); err == nil {
		t.Fatal("a ceremony from the previous process was accepted")
	}
	r = httptest.NewRequest("POST", "/auth/login/finish", nil)
	r.AddCookie(&http.Cookie{Name: ceremonyCookie, Value: cookie})
	if _, err := f.srv.takeCeremony(httptest.NewRecorder(), r, "login"); err != nil {
		t.Fatalf("the same process refused its own ceremony: %v", err)
	}
}

func newBusyFixture(t *testing.T, blocks []busy.Block, err error) *fixture {
	t.Helper()
	return newFixture(t, func(c *Config) {
		c.TailscaleLogin = ""
		c.Loc = time.UTC
		c.BusyKinds = []string{"caldav", "gcal", "ics"}
		c.Busy = func(_ context.Context, _ time.Time, accounts []string) ([]busy.Block, time.Time, error) {
			busyAsked = accounts
			return blocks, now, err
		}
	})
}

// busyAsked records the calendars the last busy request was limited to.
var busyAsked []string

// The calendar feed carries times only and keeps event ids stable, so a
// mirror can tell new blocks from ones it already copied.
func TestBusyFeedIsICalendarWithOnlyTimes(t *testing.T) {
	tomorrow := now.Add(24 * time.Hour).Truncate(24 * time.Hour)
	f := newBusyFixture(t, []busy.Block{{Start: tomorrow.Add(10 * time.Hour), End: tomorrow.Add(11*time.Hour + 30*time.Minute)}}, nil)
	ctx := context.Background()
	tok, _ := f.st.CreateToken(ctx, "Casey", store.ScopeBusy, 0, now)
	w := do(f.owner, "GET", "/busy/"+tok+"/calendar.ics", nil, nil)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/calendar") {
		t.Fatalf("feed: %d %q %s", w.Code, w.Header().Get("Content-Type"), body)
	}
	for _, want := range []string{"BEGIN:VCALENDAR\r\n", "VERSION:2.0\r\n", "DTSTART:20261028T100000Z\r\n",
		"DTEND:20261028T113000Z\r\n", "SUMMARY:Busy\r\n", "TRANSP:OPAQUE\r\n", "CLASS:PRIVATE\r\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("feed lacks %q", want)
		}
	}
	if !strings.HasSuffix(body, "END:VCALENDAR\r\n") || strings.Count(body, "BEGIN:VEVENT") != 1 {
		t.Fatalf("feed shape:\n%s", body)
	}
	if strings.Contains(body, tok) || strings.Contains(body, "Alex") {
		t.Fatal("the feed carries its token or the owner's name")
	}
	uid := func(s string) string { i := strings.Index(s, "UID:"); return s[i : i+strings.Index(s[i:], "\r\n")] }
	if again := do(f.owner, "GET", "/busy/"+tok+"/calendar.ics", nil, nil).Body.String(); uid(again) != uid(body) || len(uid(body)) < 20 {
		t.Fatalf("event id not stable: %q then %q", uid(body), uid(again))
	}
	hh, _ := f.st.CreateToken(ctx, "household-display", store.ScopeHousehold, 0, now)
	for _, bad := range []string{hh, "attn_nope"} {
		if w := do(f.owner, "GET", "/busy/"+bad+"/calendar.ics", nil, nil); w.Code != http.StatusNotFound {
			t.Errorf("feed with a non-busy token: %d", w.Code)
		}
	}
}

// A calendar that cannot be read must not look like a free calendar: a mirror
// would delete every block it copied.
func TestBusyFeedWithoutCalendarIsAnError(t *testing.T) {
	f := newBusyFixture(t, nil, errors.New("no connected calendar"))
	tok, _ := f.st.CreateToken(context.Background(), "Casey", store.ScopeBusy, 0, now)
	w := do(f.owner, "GET", "/busy/"+tok+"/calendar.ics", nil, nil)
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "VCALENDAR") {
		t.Fatalf("no calendar: %d %s", w.Code, w.Body)
	}
}

// A link that names calendars asks the busy service for those only.
func TestBusyLinkCoversItsCalendarsOnly(t *testing.T) {
	f := newBusyFixture(t, nil, nil)
	ctx := context.Background()
	tok, _ := f.st.CreateBusyLink(ctx, "work mirror", []string{"caldav:personal"}, 0, now)
	for _, path := range []string{"/busy/" + tok, "/busy/" + tok + "/calendar.ics"} {
		busyAsked = nil
		if w := do(f.owner, "GET", path, nil, nil); w.Code != http.StatusOK || strings.Join(busyAsked, " ") != "caldav:personal" {
			t.Errorf("%s: %d, asked for %v", path, w.Code, busyAsked)
		}
	}
	all, _ := f.st.CreateToken(ctx, "Casey", store.ScopeBusy, 0, now)
	busyAsked = []string{"stale"}
	if do(f.owner, "GET", "/busy/"+all, nil, nil); len(busyAsked) != 0 {
		t.Fatalf("an all-calendars link asked for %v", busyAsked)
	}
}

func TestSharingLinkForChosenCalendars(t *testing.T) {
	f := newBusyFixture(t, nil, nil)
	ctx := context.Background()
	_ = f.st.SetCreds(ctx, "caldav:personal", []byte(`{}`))
	_ = f.st.SetCreds(ctx, "gcal:work", []byte(`{}`))
	_ = f.st.SetCreds(ctx, "imap:mailbox", []byte(`{}`))
	for _, id := range []string{"caldav:personal", "gcal:work", "imap:mailbox"} {
		if err := f.st.SetEnabled(ctx, id, true); err != nil {
			t.Fatal(err)
		}
	}
	hdr := map[string]string{"Cookie": sessionCookie + "=" + f.session(t), "Origin": origin,
		"Content-Type": "application/x-www-form-urlencoded"}
	form := do(f.owner, "GET", "/sharing", nil, hdr).Body.String()
	if !strings.Contains(form, `value="caldav:personal"`) || !strings.Contains(form, `value="gcal:work"`) || strings.Contains(form, `value="imap:mailbox"`) {
		t.Fatalf("the form must offer calendars only:\n%s", form)
	}
	w := do(f.owner, "POST", "/sharing/create", strings.NewReader("label=Work+mirror&days=0&scope=selected&calendar=caldav%3Apersonal"), hdr)
	page := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(page, origin+"/busy/attn_") || !strings.Contains(page, "/calendar.ics") {
		t.Fatalf("create: %d %s", w.Code, page)
	}
	list, _ := f.st.TokensInScope(ctx, store.ScopeBusy, now)
	if len(list) != 1 || strings.Join(list[0].Accounts, " ") != "caldav:personal" {
		t.Fatalf("links %+v", list)
	}
	if !strings.Contains(do(f.owner, "GET", "/sharing", nil, hdr).Body.String(), "caldav:personal") {
		t.Fatal("the list does not say which calendars a link covers")
	}
	// Only calendars the owner has can be chosen.
	for _, bad := range []string{"imap%3Amailbox", "caldav%3Agone"} {
		do(f.owner, "POST", "/sharing/create", strings.NewReader("label=x&days=7&scope=selected&calendar="+bad), hdr)
	}
	if l, _ := f.st.TokensInScope(ctx, store.ScopeBusy, now); len(l) != 1 {
		t.Fatalf("a link was made for a calendar that is not one: %+v", l)
	}
}

func TestSharingRequiresExplicitScope(t *testing.T) {
	f := newBusyFixture(t, nil, nil)
	ctx := context.Background()
	for _, id := range []string{"gcal:work", "gcal:paused", "gcal:empty"} {
		raw := []byte(`{}`)
		if id == "gcal:empty" {
			raw = nil
		}
		if err := f.st.SetCreds(ctx, id, raw); err != nil {
			t.Fatal(err)
		}
		if err := f.st.SetEnabled(ctx, id, id != "gcal:paused"); err != nil {
			t.Fatal(err)
		}
	}
	hdr := map[string]string{"Cookie": sessionCookie + "=" + f.session(t), "Origin": origin,
		"Content-Type": "application/x-www-form-urlencoded"}
	page := do(f.owner, "GET", "/sharing", nil, hdr).Body.String()
	if strings.Contains(page, "gcal:paused") || strings.Contains(page, "gcal:empty") {
		t.Error("ineligible calendar offered")
	}
	for _, scope := range []string{"", "calendar=gcal:work", "scope=selected", "scope=selected&calendar=",
		"scope=selected&calendar=gcal:paused", "scope=selected&calendar=gcal:empty", "scope=other",
		"scope=all&calendar=gcal:work", "scope=all&scope=selected", "scope=all&calendar=%zz"} {
		w := do(f.owner, "POST", "/sharing/create", strings.NewReader("label=x&days=7&"+scope), hdr)
		if strings.Contains(w.Body.String(), origin+"/busy/attn_") {
			t.Errorf("link created for %q", scope)
		}
	}
	if links, err := f.st.TokensInScope(ctx, store.ScopeBusy, now); err != nil || len(links) != 0 {
		t.Fatalf("stored %d links: %v", len(links), err)
	}
}

func TestBusyPageShowsOnlyTimes(t *testing.T) {
	tomorrow := now.Add(24 * time.Hour).Truncate(24 * time.Hour)
	f := newBusyFixture(t, []busy.Block{{Start: tomorrow.Add(10 * time.Hour), End: tomorrow.Add(11*time.Hour + 30*time.Minute)}}, nil)
	ctx := context.Background()
	tok, _ := f.st.CreateToken(ctx, "Casey", store.ScopeBusy, 0, now)
	w := do(f.owner, "GET", "/busy/"+tok, nil, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "10:00") || !strings.Contains(w.Body.String(), "11:30") ||
		!strings.Contains(w.Body.String(), "Alex") {
		t.Fatalf("busy page: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), tok) {
		t.Fatal("the page echoes its own token")
	}
	hh, _ := f.st.CreateToken(ctx, "household-display", store.ScopeHousehold, 0, now)
	sess := f.session(t)
	for _, bad := range []string{hh, sess, "attn_nope", ""} {
		if w := do(f.owner, "GET", "/busy/"+bad, nil, nil); w.Code != http.StatusNotFound {
			t.Errorf("busy page with a non-busy token: %d", w.Code)
		}
	}
	list, _ := f.st.TokensInScope(ctx, store.ScopeBusy, now)
	_ = f.st.RevokeInScope(ctx, list[0].ID, store.ScopeBusy)
	if w := do(f.owner, "GET", "/busy/"+tok, nil, nil); w.Code != http.StatusNotFound {
		t.Fatalf("revoked link: %d", w.Code)
	}
}

func TestBusyPageWithoutCalendarSaysSo(t *testing.T) {
	f := newBusyFixture(t, nil, errors.New("no connected calendar"))
	tok, _ := f.st.CreateToken(context.Background(), "Casey", store.ScopeBusy, 0, now)
	if w := do(f.owner, "GET", "/busy/"+tok, nil, nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("no calendar: %d", w.Code)
	}
}

func TestBusyPageIsRateLimitedPerClient(t *testing.T) {
	f := newBusyFixture(t, nil, nil)
	limited := false
	for i := 0; i < 200; i++ {
		req := httptest.NewRequest("GET", "/busy/attn_guess", nil)
		req.RemoteAddr = "203.0.113.50:1"
		w := httptest.NewRecorder()
		f.owner.ServeHTTP(w, req)
		if w.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("token guessing was never limited")
	}
}

func TestSharingPage(t *testing.T) {
	f := newBusyFixture(t, nil, nil)
	ctx := context.Background()
	if w := do(f.owner, "GET", "/sharing", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("sharing without session: %d", w.Code)
	}
	hdr := map[string]string{"Cookie": sessionCookie + "=" + f.session(t), "Origin": origin,
		"Content-Type": "application/x-www-form-urlencoded"}
	w := do(f.owner, "POST", "/sharing/create", strings.NewReader("label=Casey&days=30&scope=all"), hdr)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), origin+"/busy/attn_") {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	list, _ := f.st.TokensInScope(ctx, store.ScopeBusy, now)
	if len(list) != 1 || len(list[0].Accounts) != 0 || list[0].Principal != "Casey" || !list[0].ExpiresAt.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("links %+v", list)
	}
	// The list page names links but never shows a token again.
	page := do(f.owner, "GET", "/sharing", nil, hdr).Body.String()
	if !strings.Contains(page, "Casey") || strings.Contains(page, "/busy/attn_") {
		t.Fatal("sharing page shows a stored token")
	}
	// The revoke form only revokes busy links.
	hh, _ := f.st.CreateToken(ctx, "household-display", store.ScopeHousehold, 0, now)
	hhTok, _ := f.st.LookupToken(ctx, hh, now)
	do(f.owner, "POST", "/sharing/"+itoa(hhTok.ID)+"/revoke", nil, hdr)
	if _, err := f.st.LookupToken(ctx, hh, now); err != nil {
		t.Fatal("the sharing form revoked a household token")
	}
	do(f.owner, "POST", "/sharing/"+itoa(list[0].ID)+"/revoke", nil, hdr)
	if l, _ := f.st.TokensInScope(ctx, store.ScopeBusy, now); len(l) != 0 {
		t.Fatal("busy link not revoked")
	}
	// Creating a link needs the same-origin check like every other action.
	delete(hdr, "Origin")
	if w := do(f.owner, "POST", "/sharing/create", strings.NewReader("label=x&days=7"), hdr); w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin create: %d", w.Code)
	}
}

// Browsers send "Origin: null" on form posts from pages with a strict
// referrer policy; Sec-Fetch-Site, which pages cannot forge, decides then.
func TestFormPostsWithNullOriginUseSecFetchSite(t *testing.T) {
	f := newPublicFixture(t)
	sess := f.session(t)
	post := func(hdr map[string]string) int {
		hdr["Cookie"] = sessionCookie + "=" + sess
		return do(f.owner, "POST", "/logout", nil, hdr).Code
	}
	if c := post(map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}); c != http.StatusSeeOther {
		t.Fatalf("same-origin form post with Origin null: %d", c)
	}
	sess = f.session(t)
	if c := post(map[string]string{"Sec-Fetch-Site": "same-origin"}); c != http.StatusSeeOther {
		t.Fatalf("same-origin post without Origin: %d", c)
	}
	for _, h := range []map[string]string{
		{"Origin": "null", "Sec-Fetch-Site": "cross-site"},
		{"Origin": "null", "Sec-Fetch-Site": "same-site"},
		{"Origin": "null"},
		{},
		{"Origin": "https://evil.example", "Sec-Fetch-Site": "same-origin"},
	} {
		if c := post(h); c != http.StatusForbidden {
			t.Errorf("%v: %d", h, c)
		}
	}
	if rp := do(f.owner, "GET", "/login", nil, nil).Header().Get("Referrer-Policy"); rp != "same-origin" {
		t.Errorf("Referrer-Policy %q", rp)
	}
}
