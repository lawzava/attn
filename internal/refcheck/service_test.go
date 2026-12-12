package refcheck

import (
	"bytes"
	"context"
	"encoding/base64"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/pipeline"
	"github.com/lawzava/attn/internal/ref"
	"github.com/lawzava/attn/internal/rules"
	"github.com/lawzava/attn/internal/seal"
	"github.com/lawzava/attn/internal/store"
)

func fixture(t *testing.T) (*Service, *pipeline.Pipeline, *store.Store) {
	t.Helper()
	key, _ := seal.New(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32)))
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	p := pipeline.New(st, rules.Policy{})
	return New(st, p), p, st
}

func TestPassDoneOnlyAndUnknownInvariance(t *testing.T) {
	s, p, st := fixture(t)
	ctx := context.Background()
	now := time.Now()
	states := []string{model.ItemOpen, model.ItemAcked, model.ItemSnoozed}
	for i, r := range []string{"mail:a@b", "donetick:12", "github:owner/repo/12"} {
		res, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: r, ObjectID: r, Summary: "private", Refs: []string{r}})
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			if err := st.Ack(ctx, res.ItemID, now); err != nil {
				t.Fatal(err)
			}
		}
		if i == 2 {
			if err := st.Snooze(ctx, res.ItemID, now.Add(time.Hour), now); err != nil {
				t.Fatal(err)
			}
		}
	}
	before := make([]model.Item, 3)
	for i := range before {
		before[i], _ = st.Item(ctx, int64(i+1))
		if before[i].State != states[i] {
			t.Fatal(before[i])
		}
	}
	s.Checkers = map[string]Check{"mail": func(context.Context, ref.Ref, time.Time) ref.Result { return ref.Result{Outcome: ref.Unknown} }, "donetick": func(context.Context, ref.Ref, time.Time) ref.Result { return ref.Result{Outcome: ref.Open} }, "github": func(context.Context, ref.Ref, time.Time) ref.Result { return ref.Result{Outcome: ref.Done} }}
	if err := s.Pass(ctx, now); err != nil {
		t.Fatal(err)
	}
	for i := range before {
		after, _ := st.Item(ctx, int64(i+1))
		if i < 2 && !reflect.DeepEqual(before[i], after) {
			t.Fatalf("open/unknown changed item: %+v", after)
		}
		if i == 2 && after.State != model.ItemResolved {
			t.Fatal("done not resolved")
		}
	}
	// Retrying the same check cannot append another resolution or reopen.
	if err := s.Pass(ctx, now); err != nil {
		t.Fatal(err)
	}
	statuses, err := st.RefStatuses(ctx)
	if err != nil || len(statuses) != 3 {
		t.Fatalf("status: %+v %v", statuses, err)
	}
	for _, v := range statuses {
		if v.Scheme == "mail" && (v.LastError == "" || !v.LastOK.IsZero()) {
			t.Fatal(v)
		}
		if v.Scheme == "github" && v.LastOK.IsZero() {
			t.Fatal(v)
		}
	}
}

func TestNoEnabledAccountsIsUnknown(t *testing.T) {
	s, _, st := fixture(t)
	ctx := context.Background()
	for _, scheme := range []string{"mail", "donetick", "github", "unknown"} {
		if got := s.check(ctx, ref.Ref{Scheme: scheme, Locator: "12"}, time.Now()); got != (ref.Result{Outcome: ref.Unknown}) {
			t.Fatalf("%s: %+v", scheme, got)
		}
	}
	if err := st.SetCreds(ctx, "github:disabled", []byte(`{"token":"not-used"}`)); err != nil {
		t.Fatal(err)
	}
	if got := s.check(ctx, ref.Ref{Scheme: "github", Locator: "owner/repo/12"}, time.Now()); got != (ref.Result{Outcome: ref.Unknown}) {
		t.Fatal(got)
	}
}

func TestUnknownPassDoesNotAppendObservations(t *testing.T) {
	s, p, st := fixture(t)
	ctx := context.Background()
	res, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: "unknown", ObjectID: "unknown", Refs: []string{"mail:unavailable@example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	before, err := st.Item(ctx, res.ItemID)
	if err != nil {
		t.Fatal(err)
	}
	counts, err := st.VerifyAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Pass(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	after, err := st.Item(ctx, res.ItemID)
	if err != nil {
		t.Fatal(err)
	}
	newCounts, err := st.VerifyAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) || newCounts.Observations != counts.Observations {
		t.Fatalf("unknown mutated state: before=%+v after=%+v counts=%+v", before, after, newCounts)
	}
}

func TestRunResolvesOnlyDoneAndStops(t *testing.T) {
	s, p, st := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var ids []int64
	for _, r := range []string{"mail:done@example.com", "github:owner/repo/12"} {
		res, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: r, ObjectID: r, Refs: []string{r}})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, res.ItemID)
	}
	// GitHub sorts before mail. Its unknown result must leave no observation.
	s.Checkers = map[string]Check{
		"github": func(context.Context, ref.Ref, time.Time) ref.Result { return ref.Result{Outcome: ref.Unknown} },
		"mail":   func(context.Context, ref.Ref, time.Time) ref.Result { return ref.Result{Outcome: ref.Open} },
	}
	if err := s.Pass(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	s.Checkers["mail"] = func(context.Context, ref.Ref, time.Time) ref.Result {
		return ref.Result{Outcome: ref.Unknown, Absent: true}
	}
	// The next pass has no done target. Reaching its GitHub check proves the
	// preceding resolution committed, and provides an event to stop on.
	calls := 0
	s.Checkers["github"] = func(context.Context, ref.Ref, time.Time) ref.Result {
		calls++
		if calls == 2 {
			cancel()
		}
		return ref.Result{Outcome: ref.Unknown}
	}
	finished := make(chan struct{})
	go func() { s.Run(ctx, time.Millisecond); close(finished) }()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("checker did not stop")
	}
	for i, id := range ids {
		it, err := st.Item(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		want := model.ItemOpen
		if i == 0 {
			want = model.ItemResolved
		}
		if it.State != want {
			t.Fatalf("loop item %d: %s", id, it.State)
		}
	}
}

func TestPassBoundsAndMakesProgress(t *testing.T) {
	s, p, _ := fixture(t)
	ctx := context.Background()
	for _, r := range []string{"donetick:1", "donetick:2", "donetick:3", "github:a/b/1"} {
		if _, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: r, ObjectID: r, Refs: []string{r}}); err != nil {
			t.Fatal(err)
		}
	}
	s.MaxPerPass = 2
	s.MaxPerSource = 1
	seen := map[string]bool{}
	fn := func(_ context.Context, r ref.Ref, _ time.Time) ref.Result {
		seen[r.String()] = true
		return ref.Result{Outcome: ref.Open}
	}
	s.Checkers = map[string]Check{"donetick": fn, "github": fn}
	if err := s.Pass(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(seen) > 1 {
		t.Fatalf("per source bound: %v", seen)
	}
	for i := 0; i < 4; i++ {
		if err := s.Pass(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 4 {
		t.Fatalf("starved references: %v", seen)
	}
}

func TestPassDoesNotResolveAttachmentsRaisedDuringCheck(t *testing.T) {
	for _, mode := range []string{"attach to old item", "reattach same ref", "new item after resolution"} {
		t.Run(mode, func(t *testing.T) {
			s, p, st := fixture(t)
			ctx := context.Background()
			base := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
			p.Now = func() time.Time { return base }
			raise := func(id string, refs ...string) store.Result {
				t.Helper()
				r, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:fixture", DeliveryID: id, ObjectID: id, Refs: refs})
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			checked := raise("checked", "donetick:12")
			old := checked
			if mode == "attach to old item" {
				old = raise("old")
			}
			var newer store.Result
			completion := base.Add(200 * time.Millisecond)
			s.Checkers = map[string]Check{"donetick": func(_ context.Context, _ ref.Ref, created time.Time) ref.Result {
				if !completion.After(created) {
					t.Fatalf("completion must follow checked creation: %s", created)
				}
				// All writes fall in the same Unix second. Creation timestamps and
				// a wall-clock cutoff cannot protect an old merged item's new refs.
				p.Now = func() time.Time { return base.Add(500 * time.Millisecond) }
				if mode == "new item after resolution" {
					if err := st.Dismiss(ctx, checked.ItemID, base); err != nil {
						t.Fatal(err)
					}
					newer = raise("new", "donetick:12")
				} else {
					object := "checked"
					if mode == "attach to old item" {
						object = "old"
					}
					var err error
					newer, err = p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:fixture", DeliveryID: "new-attachment", ObjectID: object, Refs: []string{"donetick:12"}})
					if err != nil || newer.ItemID != old.ItemID {
						t.Fatalf("reattachment: %+v %v", newer, err)
					}
				}
				return ref.Result{Outcome: ref.Done}
			}}
			if err := s.Pass(ctx, completion); err != nil {
				t.Fatal(err)
			}
			it, err := st.Item(ctx, newer.ItemID)
			if err != nil || it.State != model.ItemOpen {
				t.Fatalf("stale completion resolved newer attachment: %+v %v", it, err)
			}
			// A fresh check must compare completion with the attachment raise,
			// not the merged item's older creation time.
			s.Checkers["donetick"] = func(_ context.Context, _ ref.Ref, created time.Time) ref.Result {
				if !created.Equal(base.Add(500 * time.Millisecond)) {
					t.Fatalf("new attachment cutoff: %s", created)
				}
				if completion.After(created) {
					return ref.Result{Outcome: ref.Done}
				}
				return ref.Result{Outcome: ref.Open}
			}
			if err := s.Pass(ctx, base.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			it, err = st.Item(ctx, newer.ItemID)
			if err != nil || it.State != model.ItemOpen {
				t.Fatalf("old completion resolved newer attachment on recheck: %+v %v", it, err)
			}
			// A manual reference resolve must still close every current match.
			res, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:other", DeliveryID: "manual", SourceState: model.StateDone, Refs: []string{"donetick:12"}})
			if err != nil || len(res.Resolved) != 1 || res.Resolved[0] != newer.ItemID {
				t.Fatalf("manual resolve: %+v %v", res, err)
			}
		})
	}
}

func TestMergedNativeMailRepeatedPassDoesNotAppendObservations(t *testing.T) {
	s, p, st := fixture(t)
	ctx := context.Background()
	native, err := p.Ingest(ctx, model.Observation{Source: "imap", AccountID: "imap:fixture", DeliveryID: "INBOX/1/1", ObjectID: "INBOX/1/1", MailMessageID: "exact@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	merged, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:fixture", DeliveryID: "alert", Refs: []string{"mail:exact@example.com"}})
	if err != nil || merged.Created || merged.ItemID != native.ItemID {
		t.Fatalf("native mail merge: %+v %v", merged, err)
	}
	s.Checkers = map[string]Check{"mail": func(context.Context, ref.Ref, time.Time) ref.Result { return ref.Result{Outcome: ref.Open} }}
	if err := s.Pass(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	s.Checkers["mail"] = func(context.Context, ref.Ref, time.Time) ref.Result {
		return ref.Result{Outcome: ref.Unknown, Absent: true}
	}
	if err := s.Pass(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	it, err := st.Item(ctx, native.ItemID)
	if err != nil || it.State != model.ItemResolved {
		t.Fatalf("done mail: %+v %v", it, err)
	}
	before, err := st.VerifyAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Pass(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	after, err := st.VerifyAll(ctx)
	if err != nil || before.Observations != after.Observations {
		t.Fatalf("repeated Pass appended observations: before=%+v after=%+v err=%v", before, after, err)
	}
}
