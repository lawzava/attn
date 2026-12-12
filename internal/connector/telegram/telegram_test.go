package telegram

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/lawzava/attn/internal/connector/connectortest"
	"github.com/lawzava/attn/internal/model"
)

const owner = 1001

type fakeBot struct {
	mu      sync.Mutex
	updates []map[string]any
	offsets []int
	conns   map[string]int // business connection id -> user id
}

func (f *fakeBot) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = r.ParseForm()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/botTOKEN/getUpdates":
		off, _ := strconv.Atoi(r.Form.Get("offset"))
		f.offsets = append(f.offsets, off)
		var out []map[string]any
		for _, u := range f.updates {
			if int(u["update_id"].(int)) >= off {
				out = append(out, u)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": out})
	case "/botTOKEN/getBusinessConnection":
		id := r.Form.Get("business_connection_id")
		uid, ok := f.conns[id]
		if !ok {
			fmt.Fprint(w, `{"ok":false,"error_code":400,"description":"not found"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"id": id, "user": map[string]any{"id": uid}, "is_enabled": true}})
	default:
		http.NotFound(w, r)
	}
}

func msg(update int, conn string, chat int, from int, name, text string) map[string]any {
	return map[string]any{"update_id": update, "business_message": map[string]any{
		"message_id": update, "business_connection_id": conn, "date": 1700000000 + update, "text": text,
		"from": map[string]any{"id": from, "first_name": name, "username": "casey_" + strconv.Itoa(chat)},
		"chat": map[string]any{"id": chat, "type": "private", "first_name": name, "username": "casey_" + strconv.Itoa(chat)},
	}}
}

func TestTelegramBusinessMessages(t *testing.T) {
	f := &fakeBot{conns: map[string]int{"bc-owner": owner, "bc-stranger": 4242}}
	f.updates = []map[string]any{
		msg(1, "bc-owner", 55, 55, "Casey", "dinner at 8?"),
		msg(2, "bc-stranger", 66, 66, "Mallory", "someone else's business account"),
		msg(3, "bc-owner", 55, 55, "Casey", "or 9"),
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c, err := New([]byte(fmt.Sprintf(`{"bot_token":"TOKEN","owner_id":%d,"api_url":%q}`, owner, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	c.(*Conn).pollTimeout = 0
	sink := connectortest.New(t, "telegram", "telegram:me")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, sink.Env("", nil)) }()

	connectortest.Eventually(t, "dm", func() bool {
		items := sink.Open(t)
		return len(items) == 1 && items[0].Count == 2
	})
	it := sink.Open(t)[0]
	if it.Kind != model.KindDM || it.Actor != "Casey" || it.Summary != "or 9" || it.Link != "https://t.me/casey_55" {
		t.Fatalf("item %+v", it)
	}
	connectortest.Eventually(t, "offset persisted", func() bool { return sink.Cursor() == "4" })

	// The owner answering from their own account resolves the chat.
	f.mu.Lock()
	f.updates = append(f.updates, msg(4, "bc-owner", 55, owner, "Alex", "8 works"))
	f.mu.Unlock()
	connectortest.Eventually(t, "reply resolves", func() bool { return len(sink.Open(t)) == 0 })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCreds(t *testing.T) {
	for _, c := range []string{`{}`, `{"bot_token":"x"}`, `{"bot_token":"x","owner_id":1,"api_url":"https://evil.example"}`} {
		if _, err := New([]byte(c)); err == nil {
			t.Errorf("accepted %s", c)
		}
	}
}

func TestCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/botTOKEN/getMe" {
			fmt.Fprint(w, `{"ok":true,"result":{"id":7,"is_bot":true,"username":"attn_bot"}}`)
			return
		}
		fmt.Fprint(w, `{"ok":false,"error_code":401}`)
	}))
	defer srv.Close()
	if err := Check(context.Background(), []byte(fmt.Sprintf(`{"bot_token":"TOKEN","owner_id":1,"api_url":%q}`, srv.URL))); err != nil {
		t.Fatal(err)
	}
	if err := Check(context.Background(), []byte(fmt.Sprintf(`{"bot_token":"BAD","owner_id":1,"api_url":%q}`, srv.URL))); err == nil || strings.Contains(err.Error(), "BAD") {
		t.Fatalf("bad token: %v", err)
	}
}
