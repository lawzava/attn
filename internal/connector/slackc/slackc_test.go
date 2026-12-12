package slackc

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/lawzava/attn/internal/connector/connectortest"
	"github.com/lawzava/attn/internal/model"
)

// fakeSlack serves the Web API calls the connector makes and one Socket
// Mode WebSocket that the test drives.
type fakeSlack struct {
	t        *testing.T
	srv      *httptest.Server
	events   chan string // envelopes to push
	acks     chan string // envelope ids acknowledged
	mu       sync.Mutex
	mentions []map[string]any
	mine     []map[string]any
	history  map[string][]map[string]any
	ims      []map[string]any
}

func newFakeSlack(t *testing.T) *fakeSlack {
	f := &fakeSlack{t: t, events: make(chan string, 16), acks: make(chan string, 16), history: map[string][]map[string]any{}}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v map[string]any) {
		v["ok"] = true
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/api/auth.test", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("token") != "xoxp-user" && r.Header.Get("Authorization") != "Bearer xoxp-user" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":false,"error":"invalid_auth"}`)
			return
		}
		reply(w, map[string]any{"user_id": "UME", "team_id": "T1", "url": "https://acme.slack.com/"})
	})
	mux.HandleFunc("/api/apps.connections.open", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer xapp-app" {
			w.WriteHeader(401)
			return
		}
		reply(w, map[string]any{"url": "ws" + strings.TrimPrefix(f.srv.URL, "http") + "/ws"})
	})
	mux.HandleFunc("/api/users.info", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		reply(w, map[string]any{"user": map[string]any{"id": r.Form.Get("user"), "name": "casey", "real_name": "Casey Reed",
			"profile": map[string]any{"display_name": "Casey"}}})
	})
	mux.HandleFunc("/api/search.messages", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		matches := f.mentions
		if strings.HasPrefix(r.Form.Get("query"), "from:") {
			matches = f.mine
		}
		reply(w, map[string]any{"messages": map[string]any{"matches": matches, "total": len(matches)}})
	})
	mux.HandleFunc("/api/conversations.list", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		reply(w, map[string]any{"channels": f.ims, "response_metadata": map[string]any{"next_cursor": ""}})
	})
	mux.HandleFunc("/api/conversations.history", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		reply(w, map[string]any{"messages": f.history[r.Form.Get("channel")], "has_more": false})
	})
	// The fake accepts any Origin; the client is not a browser.
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.WriteJSON(map[string]any{"type": "hello", "num_connections": 1, "connection_info": map[string]any{"app_id": "A1"}})
		go func() {
			for {
				var m map[string]any
				if err := c.ReadJSON(&m); err != nil {
					return
				}
				if id, ok := m["envelope_id"].(string); ok {
					f.acks <- id
				}
			}
		}()
		for {
			select {
			case e := <-f.events:
				if err := c.WriteMessage(websocket.TextMessage, []byte(e)); err != nil {
					return
				}
			case <-r.Context().Done():
				return
			}
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func envelope(id, channel, chType, user, text, ts, thread string) string {
	ev := map[string]any{"type": "message", "channel": channel, "channel_type": chType, "user": user, "text": text, "ts": ts}
	if thread != "" {
		ev["thread_ts"] = thread
	}
	b, _ := json.Marshal(map[string]any{
		"envelope_id": id, "type": "events_api", "accepts_response_payload": false,
		"payload": map[string]any{"type": "event_callback", "team_id": "T1", "api_app_id": "A1", "event_id": "Ev" + id, "event": ev},
	})
	return string(b)
}

func (f *fakeSlack) creds() []byte {
	return []byte(fmt.Sprintf(`{"app_token":"xapp-app","user_token":"xoxp-user","api_url":%q}`, f.srv.URL+"/api/"))
}

func (f *fakeSlack) waitAck(t *testing.T, id string) {
	t.Helper()
	select {
	case got := <-f.acks:
		if got != id {
			t.Fatalf("ack %q, want %q", got, id)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no ack for %s", id)
	}
}

func bySummary(items []model.Item, s string) *model.Item {
	for i := range items {
		if items[i].Summary == s {
			return &items[i]
		}
	}
	return nil
}

func start(t *testing.T, f *fakeSlack, sink *connectortest.Sink, cursor string) func() {
	c, err := New(f.creds())
	if err != nil {
		t.Fatal(err)
	}
	c.(*Conn).every = 100 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, sink.Env(cursor, nil)) }()
	return func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	}
}

func TestSlackDMsMentionsAndReplies(t *testing.T) {
	var logs connectortest.LogBuffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	f := newFakeSlack(t)
	sink := connectortest.New(t, "slack", "slack:acme")
	stop := start(t, f, sink, "")

	// A DM, then a second message in the same DM: one item, count 2, acked after commit.
	f.events <- envelope("e1", "D1", "im", "U2", "are you around?", "1700000001.000100", "")
	f.waitAck(t, "e1")
	f.events <- envelope("e2", "D1", "im", "U2", "need the deck by 3", "1700000002.000100", "")
	f.waitAck(t, "e2")
	connectortest.Eventually(t, "dm item", func() bool {
		it := bySummary(sink.Open(t), "need the deck by 3")
		return it != nil && it.Count == 2
	})
	dm := bySummary(sink.Open(t), "need the deck by 3")
	if dm.Kind != model.KindDM || dm.Actor != "Casey" || dm.Link != "https://acme.slack.com/archives/D1/p1700000002000100" {
		t.Fatalf("dm %+v", dm)
	}
	// A redelivered envelope is acknowledged and stays a single item.
	f.events <- envelope("e2", "D1", "im", "U2", "need the deck by 3", "1700000002.000100", "")
	f.waitAck(t, "e2")

	// My reply in the DM resolves it.
	f.events <- envelope("e3", "D1", "im", "UME", "sure, 2 min", "1700000003.000100", "")
	f.waitAck(t, "e3")
	connectortest.Eventually(t, "reply resolves", func() bool { return bySummary(sink.Open(t), "need the deck by 3") == nil })

	// A mention found by search, then my reply in that thread found by search.
	nowTS := time.Now().Unix()
	mTS, rTS, thTS := fmt.Sprintf("%d.000200", nowTS-60), fmt.Sprintf("%d.000100", nowTS-30), fmt.Sprintf("%d.000100", nowTS-120)
	f.mu.Lock()
	f.mentions = []map[string]any{{"ts": mTS, "user": "U3", "text": "<@UME> can you review?",
		"channel":   map[string]any{"id": "C9", "name": "ops"},
		"permalink": "https://acme.slack.com/archives/C9/p1?thread_ts=" + thTS}}
	f.mu.Unlock()
	connectortest.Eventually(t, "mention", func() bool {
		it := bySummary(sink.Open(t), "<@UME> can you review?")
		return it != nil && it.Kind == model.KindMention
	})
	f.mu.Lock()
	f.mine = []map[string]any{{"ts": rTS, "user": "UME", "text": "done",
		"channel":   map[string]any{"id": "C9", "name": "ops"},
		"permalink": "https://acme.slack.com/archives/C9/p2?thread_ts=" + thTS}}
	f.mu.Unlock()
	connectortest.Eventually(t, "thread reply resolves mention", func() bool { return bySummary(sink.Open(t), "<@UME> can you review?") == nil })
	stop()

	for _, leak := range []string{"deck", "review?", "xoxp-user", "xapp-app"} {
		if strings.Contains(logs.String(), leak) {
			t.Errorf("log contains %q", leak)
		}
	}
}

func TestSlackBackfillsDMsAfterAGap(t *testing.T) {
	f := newFakeSlack(t)
	f.ims = []map[string]any{{"id": "D7", "is_im": true}}
	f.history["D7"] = []map[string]any{
		{"type": "message", "user": "U2", "text": "sent while attn was down", "ts": "1700000100.000100"},
		{"type": "message", "user": "U2", "text": "older than the cursor", "ts": "1699999000.000100"},
	}
	sink := connectortest.New(t, "slack", "slack:acme")
	stop := start(t, f, sink, `{"dm_ts":"1700000000.000000"}`)
	connectortest.Eventually(t, "backfill", func() bool { return bySummary(sink.Open(t), "sent while attn was down") != nil })
	stop()
	if bySummary(sink.Open(t), "older than the cursor") != nil {
		t.Fatal("backfill raised a message older than the cursor")
	}
}

func TestCreds(t *testing.T) {
	for _, c := range []string{`{}`, `{"app_token":"xapp-1"}`, `{"app_token":"xoxb-1","user_token":"xoxp-1"}`,
		`{"app_token":"xapp-1","user_token":"xoxp-1","api_url":"https://evil.example/api/"}`} {
		if _, err := New([]byte(c)); err == nil {
			t.Errorf("accepted %s", c)
		}
	}
}

func TestCheck(t *testing.T) {
	f := newFakeSlack(t)
	if err := Check(context.Background(), f.creds()); err != nil {
		t.Fatal(err)
	}
	bad := []byte(fmt.Sprintf(`{"app_token":"xapp-wrong","user_token":"xoxp-user","api_url":%q}`, f.srv.URL+"/api/"))
	if err := Check(context.Background(), bad); err == nil {
		t.Fatal("wrong app token accepted")
	}
	bad = []byte(fmt.Sprintf(`{"app_token":"xapp-app","user_token":"xoxp-wrong","api_url":%q}`, f.srv.URL+"/api/"))
	if err := Check(context.Background(), bad); err == nil {
		t.Fatal("wrong user token accepted")
	}
}
