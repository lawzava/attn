package gcal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

type memCreds struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (m *memCreds) Creds(_ context.Context, id string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.m[id], nil
}

func (m *memCreds) SetCreds(_ context.Context, id string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.m[id] = b
	return nil
}

func TestConnectFlow(t *testing.T) {
	var verifier string
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("code") != "auth-code" || r.PostForm.Get("code_verifier") == "" {
			w.WriteHeader(400)
			return
		}
		verifier = r.PostForm.Get("code_verifier")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"a","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tokenSrv.Close()
	st := &memCreds{m: map[string][]byte{
		"gcal:work": []byte(fmt.Sprintf(`{"client_id":"cid","client_secret":"cs","token_url":%q}`, tokenSrv.URL)),
	}}
	c := NewConnect(st, "https://attn.example.org:9443")

	w := httptest.NewRecorder()
	c.Start(w, httptest.NewRequest("GET", "/oauth/google/start?account=gcal:work", nil))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	q := loc.Query()
	if loc.Host != "accounts.google.com" || q.Get("client_id") != "cid" || q.Get("access_type") != "offline" ||
		q.Get("prompt") != "consent" || q.Get("code_challenge_method") != "S256" ||
		q.Get("redirect_uri") != "https://attn.example.org:9443/oauth/google/callback" ||
		!strings.Contains(q.Get("scope"), "calendar.events.readonly") || q.Get("state") == "" {
		t.Fatalf("auth url %s", loc)
	}
	state := q.Get("state")

	bad := httptest.NewRecorder()
	c.Callback(bad, httptest.NewRequest("GET", "/oauth/google/callback?state=forged&code=auth-code", nil))
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("forged state: %d", bad.Code)
	}
	w = httptest.NewRecorder()
	c.Callback(w, httptest.NewRequest("GET", "/oauth/google/callback?state="+state+"&code=auth-code", nil))
	if w.Code != http.StatusSeeOther || verifier == "" {
		t.Fatalf("callback: %d %s", w.Code, w.Body)
	}
	var saved map[string]any
	_ = json.Unmarshal(st.m["gcal:work"], &saved)
	if saved["refresh_token"] != "new-refresh" || saved["client_id"] != "cid" {
		t.Fatalf("saved creds %v", saved)
	}
	again := httptest.NewRecorder()
	c.Callback(again, httptest.NewRequest("GET", "/oauth/google/callback?state="+state+"&code=auth-code", nil))
	if again.Code != http.StatusBadRequest {
		t.Fatalf("state reuse: %d", again.Code)
	}
	if strings.Contains(w.Body.String()+w.Header().Get("Location"), "new-refresh") {
		t.Fatal("refresh token echoed")
	}
}

func TestConnectNeedsClientCreds(t *testing.T) {
	c := NewConnect(&memCreds{m: map[string][]byte{}}, "https://x.example")
	w := httptest.NewRecorder()
	c.Start(w, httptest.NewRequest("GET", "/oauth/google/start?account=gcal:none", nil))
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "err=1") {
		t.Fatalf("start without creds: %d %s", w.Code, w.Header().Get("Location"))
	}
}

func TestCheck(t *testing.T) {
	f, srv, _ := setup(t)
	_ = f
	ok := []byte(`{"client_id":"cid","client_secret":"cs","refresh_token":"refresh-1","api_base":"` + srv.URL + `/calendar/v3","token_url":"` + srv.URL + `/token"}`)
	if err := Check(context.Background(), ok); err != nil {
		t.Fatal(err)
	}
	if err := Check(context.Background(), []byte(`{"client_id":"cid","client_secret":"cs"}`)); err != nil {
		t.Fatalf("client only (connect follows): %v", err)
	}
	bad := []byte(`{"client_id":"cid","client_secret":"cs","refresh_token":"revoked","api_base":"` + srv.URL + `/calendar/v3","token_url":"` + srv.URL + `/token"}`)
	if err := Check(context.Background(), bad); err == nil {
		t.Fatal("revoked refresh token accepted")
	}
}

func (m *memCreds) ReplaceCreds(_ context.Context, id string, expected, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if string(m.m[id]) != string(expected) {
		return errors.New("conflict")
	}
	m.m[id] = b
	return nil
}
