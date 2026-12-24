package gcal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/connector/connectortest"
	"github.com/lawzava/attn/internal/model"
)

// fakeGoogle serves the token endpoint and the two Calendar endpoints attn uses.
type fakeGoogle struct {
	mu        sync.Mutex
	t         *testing.T
	deltas    map[string]map[string]any // syncToken ("" = full sync) -> response
	gone      map[string]bool           // syncTokens that answer 410
	soon      []map[string]any
	soonNext  string // nextPageToken for single-event queries
	refreshes int
	fullSyncs []string // timeMin of each sync without a token
}

func (f *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/token" {
		_ = r.ParseForm()
		if r.PostForm.Get("refresh_token") != "refresh-1" || r.PostForm.Get("grant_type") != "refresh_token" {
			w.WriteHeader(400)
			return
		}
		f.refreshes++
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"access-1","token_type":"Bearer","expires_in":3600}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer access-1" {
		w.WriteHeader(401)
		return
	}
	if r.URL.Path != "/calendar/v3/calendars/primary/events" {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	if q.Get("singleEvents") == "true" { // the soon window
		_ = json.NewEncoder(w).Encode(map[string]any{"items": f.soon, "nextPageToken": f.soonNext})
		return
	}
	tok := q.Get("syncToken")
	if tok != "" && (q.Get("timeMin") != "" || q.Get("timeMax") != "") {
		f.t.Errorf("syncToken sent with timeMin/timeMax")
	}
	if tok == "" {
		f.fullSyncs = append(f.fullSyncs, q.Get("timeMin"))
	}
	if f.gone[tok] {
		w.WriteHeader(http.StatusGone)
		return
	}
	resp, ok := f.deltas[tok]
	if !ok {
		resp = map[string]any{"items": []any{}, "nextSyncToken": tok}
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func ev(id, summary string, start time.Time, updated time.Time, mine string) map[string]any {
	e := map[string]any{
		"id": id, "iCalUID": id + "@google.com", "status": "confirmed", "summary": summary,
		"htmlLink": "https://www.google.com/calendar/event?eid=" + id, "updated": updated.UTC().Format(time.RFC3339),
		"start":     map[string]string{"dateTime": start.UTC().Format(time.RFC3339)},
		"end":       map[string]string{"dateTime": start.Add(time.Hour).UTC().Format(time.RFC3339)},
		"organizer": map[string]any{"email": "casey@example.com", "displayName": "Casey"},
	}
	if mine != "" {
		e["attendees"] = []map[string]any{{"email": "me@example.com", "self": true, "responseStatus": mine}}
	}
	return e
}

func setup(t *testing.T) (*fakeGoogle, *httptest.Server, *Conn) {
	f := &fakeGoogle{t: t, deltas: map[string]map[string]any{}, gone: map[string]bool{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	raw := fmt.Sprintf(`{"client_id":"cid","client_secret":"csecret","refresh_token":"refresh-1","api_base":%q,"token_url":%q}`,
		srv.URL+"/calendar/v3", srv.URL+"/token")
	c, err := New([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	k := c.(*Conn)
	k.every = 50 * time.Millisecond
	return f, srv, k
}

func bySummary(items []model.Item, s string) *model.Item {
	for i := range items {
		if items[i].Summary == s {
			return &items[i]
		}
	}
	return nil
}

func TestCalendarSync(t *testing.T) {
	f, _, k := setup(t)
	// A fixed midday clock: "today" must not cross midnight while the test runs.
	n := time.Now()
	now := time.Date(n.Year(), n.Month(), n.Day(), 12, 0, 0, 0, time.Local)
	in3days := now.Add(72 * time.Hour)
	todayLater := now.Add(3 * time.Hour)
	if todayLater.Day() != now.Day() {
		todayLater = now.Add(time.Minute * 20)
	}
	f.deltas[""] = map[string]any{"nextSyncToken": "t1", "items": []any{
		ev("inv1", "Planning", in3days, now.Add(-time.Hour), "needsAction"),
		ev("acc1", "Standup", todayLater, now.Add(-time.Hour), "accepted"),
	}}
	sink := connectortest.New(t, "gcal", "gcal:work")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	sink.Now = func() time.Time { return now }
	env := sink.Env("", nil)
	go func() { done <- k.Run(ctx, env) }()

	connectortest.Eventually(t, "invite", func() bool { return bySummary(sink.Open(t), "Planning") != nil })
	if inv := bySummary(sink.Open(t), "Planning"); inv.Kind != model.KindInvite || inv.Actor != "Casey" || !strings.HasPrefix(inv.Link, "https://www.google.com/calendar/") {
		t.Fatalf("invite %+v", inv)
	}
	if bySummary(sink.Open(t), "Standup") != nil {
		t.Fatal("initial sync raised an unchanged accepted event")
	}
	f.mu.Lock()
	if len(f.fullSyncs) == 0 || f.fullSyncs[0] == "" {
		t.Errorf("full sync without timeMin: %v", f.fullSyncs)
	}
	f.mu.Unlock()

	// Incremental: the invite is accepted elsewhere, today's standup moves.
	f.mu.Lock()
	f.deltas["t1"] = map[string]any{"nextSyncToken": "t2", "items": []any{
		ev("inv1", "Planning", in3days, now, "accepted"),
		ev("acc1", "Standup", todayLater.Add(30*time.Minute), now, "accepted"),
	}}
	f.mu.Unlock()
	connectortest.Eventually(t, "delta applied", func() bool {
		open := sink.Open(t)
		ch := bySummary(open, "Standup")
		return bySummary(open, "Planning") == nil && ch != nil && ch.Kind == model.KindEventChanged
	})

	// An expired sync token forces a full resync without duplicating items.
	f.mu.Lock()
	f.gone["t2"] = true
	f.deltas[""] = map[string]any{"nextSyncToken": "t3", "items": []any{
		ev("acc1", "Standup", todayLater.Add(30*time.Minute), now, "accepted"),
	}}
	f.mu.Unlock()
	connectortest.Eventually(t, "resync after 410", func() bool { return strings.Contains(sink.Cursor(), "t3") })
	if n := len(sink.Open(t)); n != 1 {
		t.Fatalf("after resync %d open items", n)
	}

	// An event starting within ten minutes is urgent and expires at its end.
	f.mu.Lock()
	f.soon = []map[string]any{ev("soon1", "1:1 with Casey", now.Add(5*time.Minute), now, "accepted")}
	f.mu.Unlock()
	connectortest.Eventually(t, "soon", func() bool { return bySummary(sink.Open(t), "1:1 with Casey") != nil })
	if s := bySummary(sink.Open(t), "1:1 with Casey"); s.Kind != model.KindEventSoon || s.Severity != model.Urgent || s.ExpiresAt.IsZero() {
		t.Fatalf("soon item %+v", s)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refreshes == 0 {
		t.Fatal("refresh token never used")
	}
}

func TestDeclinedSoonEventIsSkipped(t *testing.T) {
	f, _, k := setup(t)
	now := time.Now()
	f.soon = []map[string]any{ev("d1", "Declined thing", now.Add(5*time.Minute), now, "declined")}
	sink := connectortest.New(t, "gcal", "gcal:work")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- k.Run(ctx, sink.Env("", nil)) }()
	connectortest.Eventually(t, "a sync", func() bool { return sink.OKs() > 1 })
	cancel()
	<-done
	if len(sink.Open(t)) != 0 {
		t.Fatal("declined event raised")
	}
}

func TestCredsValidation(t *testing.T) {
	for _, c := range []string{`{}`, `{"client_id":"a","client_secret":"b"}`,
		`{"client_id":"a","client_secret":"b","refresh_token":"r","api_base":"https://evil.example"}`} {
		if _, err := New([]byte(c)); err == nil {
			t.Errorf("accepted %s", c)
		}
	}
}
