package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lawzava/attn/internal/model"
)

func TestNtfySendsNoContent(t *testing.T) {
	var got *http.Request
	var body string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	}))
	defer srv.Close()
	n := NewNtfy(srv.URL+"/attn-topic", "tk_secret", "https://attn.example.org:9443")
	n.client = srv.Client()
	n.Notify(context.Background(), model.Item{ID: 7, Kind: model.KindDM, Severity: model.Urgent,
		Reason: "Slack DM · secret-org", Actor: "Casey", Summary: "PRIVATE text"})
	if got == nil {
		t.Fatal("no request")
	}
	all := body + got.Header.Get("Title") + got.Header.Get("Click") + got.Header.Get("Tags")
	for _, leak := range []string{"secret-org", "Casey", "PRIVATE"} {
		if strings.Contains(all, leak) {
			t.Errorf("push carries %q", leak)
		}
	}
	if got.Header.Get("Authorization") != "Bearer tk_secret" || got.Header.Get("Priority") != "high" ||
		got.Header.Get("Click") != "https://attn.example.org:9443/" {
		t.Fatalf("headers %v", got.Header)
	}
}
