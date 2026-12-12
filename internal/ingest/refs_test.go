package ingest

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/store"
)

func TestReferencesResolveAcrossAccountsAndExpire(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		path, body string
		secret     []byte
	}{
		{"/in/vps", `{"id":"a","type":"alert","name":"agent","refs":["mail:<Unique@EXAMPLE.COM>"],"expires_at":"2026-10-27T10:00:00Z"}`, vpsSecret},
		{"/in/webhook/ci", `{"id":"b","title":"agent","refs":["github:Owner/Repo#12"]}`, ciSecret},
	} {
		if w := f.post(tc.path, tc.body, tc.secret); w.Code != http.StatusOK {
			t.Fatalf("raise: %d %s", w.Code, w.Body)
		}
	}
	if len(f.open(t)) != 2 {
		t.Fatal("expected independent items")
	}
	if w := f.post("/in/webhook/ci", `{"id":"resolve","state":"resolved","refs":["MAIL:Unique@example.com","github:owner/repo/12"]}`, ciSecret); w.Code != 200 {
		t.Fatalf("resolve: %d %s", w.Code, w.Body)
	}
	if len(f.open(t)) != 0 {
		t.Fatal("cross-account resolve left items open")
	}
	if w := f.post("/in/vps", `{"id":"expire","type":"session","name":"expiry","expires_at":"2026-10-27T10:00:00Z"}`, vpsSecret); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if err := f.st.Sweep(context.Background(), now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if items, _ := f.st.Items(context.Background(), store.ListOpen, now); len(items) != 0 {
		t.Fatal("expiry did not resolve")
	}
}

func TestReferenceValidationRejectsBeforePersist(t *testing.T) {
	for _, refs := range []string{`["unknown:secret"]`, `["mail:a b@c"]`, `["github:owner/repo/0"]`, `["mail:"]`, `["mail:a@b","mail:a@b","mail:a@b","mail:a@b","mail:a@b","mail:a@b","mail:a@b","mail:a@b","mail:a@b"]`} {
		f := newFixture(t)
		b := fmt.Sprintf(`{"id":"bad","type":"alert","name":"x","refs":%s}`, refs)
		if w := f.post("/in/vps", b, vpsSecret); w.Code != 400 {
			t.Fatalf("invalid refs: %d %s", w.Code, w.Body)
		}
		if len(f.open(t)) != 0 {
			t.Fatal("invalid reference persisted")
		}
	}
}
