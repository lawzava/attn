package refcheck

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/connector"
	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/pipeline"
	"github.com/lawzava/attn/internal/ref"
	"github.com/lawzava/attn/internal/rules"
	"github.com/lawzava/attn/internal/seal"
	"github.com/lawzava/attn/internal/store"
)

func TestAbsenceRequiresPersistedAttachmentPresence(t *testing.T) {
	for _, r := range []string{"mail:missing@example.com", "donetick:12"} {
		t.Run(r, func(t *testing.T) {
			ctx := context.Background()
			key, _ := seal.New(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32)))
			path := filepath.Join(t.TempDir(), "presence.db")
			st, err := store.Open(path, key)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			p := pipeline.New(st, rules.Policy{})
			s := New(st, p)
			raise := func() store.Result {
				t.Helper()
				v, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:fixture", DeliveryID: r, ObjectID: r, Refs: []string{r}})
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			id := raise().ItemID
			parsed, _ := ref.Parse(r)
			out := ref.Result{Outcome: ref.Unknown, Absent: true}
			check := func(context.Context, ref.Ref, time.Time) ref.Result { return out }
			s.Checkers = map[string]Check{parsed.Scheme: check}
			before, _ := st.Item(ctx, id)
			counts, _ := st.VerifyAll(ctx)
			if err := s.Pass(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			after, _ := st.Item(ctx, id)
			newCounts, _ := st.VerifyAll(ctx)
			if !reflect.DeepEqual(before, after) || counts.Observations != newCounts.Observations {
				t.Fatalf("never-seen absence changed item: before=%+v after=%+v", before, after)
			}
			status, _ := st.RefStatuses(ctx)
			if len(status) != 1 || status[0].LastError != "upstream unknown" || !status[0].LastOK.IsZero() {
				t.Fatalf("unseen status: %+v", status)
			}
			out = ref.Result{Outcome: ref.Open}
			if err := s.Pass(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			st, err = store.Open(path, key)
			if err != nil {
				t.Fatal(err)
			}
			p = pipeline.New(st, rules.Policy{})
			s = New(st, p)
			out = ref.Result{Outcome: ref.Unknown, Absent: true}
			s.Checkers = map[string]Check{parsed.Scheme: check}
			if err := s.Pass(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			after, _ = st.Item(ctx, id)
			if after.State != model.ItemResolved {
				t.Fatalf("persisted presence did not permit absence: %+v", after)
			}
			status, _ = st.RefStatuses(ctx)
			if len(status) != 1 || status[0].LastError != "" || status[0].LastOK.IsZero() {
				t.Fatalf("seen status: %+v", status)
			}
		})
	}
}

func TestOpenPresenceDoesNotCrossAttachmentGenerations(t *testing.T) {
	for _, mode := range []string{"re-raise after open", "re-raise during open check", "new attachment during open check", "mixed seen and unseen", "new item after resolution", "re-raise during absence check"} {
		t.Run(mode, func(t *testing.T) {
			s, p, st := fixture(t)
			ctx := context.Background()
			raise := func(delivery, object string, refs ...string) store.Result {
				t.Helper()
				r, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:fixture", DeliveryID: delivery, ObjectID: object, Refs: refs})
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			seen := raise("seen", "seen", "mail:exact@example.com")
			unseen := seen
			if mode == "new attachment during open check" || mode == "mixed seen and unseen" {
				unseen = raise("old", "old")
			}
			s.Checkers = map[string]Check{"mail": func(context.Context, ref.Ref, time.Time) ref.Result {
				if mode == "re-raise during open check" {
					unseen = raise("new", "seen", "mail:exact@example.com")
				}
				if mode == "new attachment during open check" {
					unseen = raise("new", "old", "mail:exact@example.com")
				}
				return ref.Result{Outcome: ref.Open}
			}}
			if err := s.Pass(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			if mode == "re-raise after open" {
				unseen = raise("new", "seen", "mail:exact@example.com")
			}
			if mode == "mixed seen and unseen" {
				unseen = raise("new", "old", "mail:exact@example.com")
			}
			if mode == "new item after resolution" {
				if err := st.Dismiss(ctx, seen.ItemID, time.Now()); err != nil {
					t.Fatal(err)
				}
				unseen = raise("new", "new", "mail:exact@example.com")
			}
			before, _ := st.Item(ctx, unseen.ItemID)
			s.Checkers["mail"] = func(context.Context, ref.Ref, time.Time) ref.Result {
				if mode == "re-raise during absence check" {
					unseen = raise("new", "seen", "mail:exact@example.com")
					before, _ = st.Item(ctx, unseen.ItemID)
				}
				return ref.Result{Outcome: ref.Unknown, Absent: true}
			}
			if err := s.Pass(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			after, _ := st.Item(ctx, unseen.ItemID)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("unseen generation changed: before=%+v after=%+v", before, after)
			}
			// A stale absence check must not prime presence for the next pass.
			s.Checkers["mail"] = func(context.Context, ref.Ref, time.Time) ref.Result {
				return ref.Result{Outcome: ref.Unknown, Absent: true}
			}
			if err := s.Pass(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			after, _ = st.Item(ctx, unseen.ItemID)
			if !reflect.DeepEqual(before, after) {
				t.Fatal("fresh absence inherited stale presence")
			}
			if seen.ItemID != unseen.ItemID {
				it, _ := st.Item(ctx, seen.ItemID)
				if it.State != model.ItemResolved {
					t.Fatalf("seen attachment stayed unresolved: %+v", it)
				}
			}
			status, _ := st.RefStatuses(ctx)
			if len(status) != 1 || status[0].LastError != "upstream unknown" {
				t.Fatalf("mixed/unseen status: %+v", status)
			}
		})
	}
}

type evidenceTransport func(*http.Request) (*http.Response, error)

func (f evidenceTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHTTPCompletionAndDeletionEvidence(t *testing.T) {
	for _, mode := range []string{"chore deletion", "chore completed", "github closed"} {
		t.Run(mode, func(t *testing.T) {
			s, p, st := fixture(t)
			ctx := context.Background()
			scheme, account, locator := "donetick", "donetick:fixture", "donetick:12"
			raw := []byte(`{"url":"https://donetick.invalid","token":"fixture-only"}`)
			if mode == "github closed" {
				scheme, account, locator = "github", "github:fixture", "github:owner/repo/12"
				raw = []byte(`{"token":"fixture-only"}`)
			}
			if err := st.SetCreds(ctx, account, raw); err != nil {
				t.Fatal(err)
			}
			if err := st.SetEnabled(ctx, account, true); err != nil {
				t.Fatal(err)
			}
			s.budgets[scheme] = connector.NewBudget(1000, 100, "test-evidence")
			state := mode
			previous := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = previous })
			http.DefaultTransport = evidenceTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method != "GET" || (r.URL.Host != "donetick.invalid" && r.URL.Host != "api.github.com") {
					t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
				}
				body, code := `{"res":{"id":12}}`, http.StatusOK
				switch {
				case state == "chore deletion":
					body, code = `{"error":"Chore not found"}`, http.StatusNotFound
				case state == "github closed":
					body = `{"state":"closed"}`
				case strings.HasSuffix(r.URL.Path, "/history"):
					body = `{"res":[]}`
					if state == "chore completed" {
						body = `{"res":[{"choreId":12,"status":1,"performedAt":"2099-01-01T00:00:00Z"}]}`
					}
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})
			v, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:fixture", DeliveryID: mode, Refs: []string{locator}})
			if err != nil {
				t.Fatal(err)
			}
			before, err := st.Item(ctx, v.ItemID)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Pass(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			after, err := st.Item(ctx, v.ItemID)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "chore deletion" {
				if !reflect.DeepEqual(before, after) {
					t.Fatal("never-seen HTTP 404 resolved chore")
				}
				status, err := st.RefStatuses(ctx)
				if err != nil || len(status) != 1 || status[0].LastError != "upstream unknown" {
					t.Fatalf("404 status: %+v %v", status, err)
				}
				state = "open"
				if err := s.Pass(ctx, time.Now()); err != nil {
					t.Fatal(err)
				}
				state = "chore deletion"
				if err := s.Pass(ctx, time.Now()); err != nil {
					t.Fatal(err)
				}
				after, err = st.Item(ctx, v.ItemID)
				if err != nil {
					t.Fatal(err)
				}
			}
			if after.State != model.ItemResolved {
				t.Fatalf("completion did not resolve: %+v", after)
			}
			status, err := st.RefStatuses(ctx)
			if err != nil || len(status) != 1 || status[0].LastError != "" || status[0].LastOK.IsZero() {
				t.Fatalf("done status: %+v %v", status, err)
			}
		})
	}
}
