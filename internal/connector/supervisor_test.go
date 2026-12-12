package connector

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/pipeline"
	"github.com/lawzava/attn/internal/rules"
	"github.com/lawzava/attn/internal/seal"
	"github.com/lawzava/attn/internal/store"
)

func testStore(t *testing.T) *store.Store {
	t.Helper()
	s, _ := seal.New(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32)))
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"), s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

type fake struct {
	runs   atomic.Int32
	failN  int32
	panicN int32
	creds  []byte
	mu     sync.Mutex
}

func (f *fake) Run(ctx context.Context, env Env) error {
	n := f.runs.Add(1)
	if n <= f.panicN {
		panic("boom")
	}
	if n <= f.panicN+f.failN {
		return errors.New("upstream said 503")
	}
	f.mu.Lock()
	f.creds = env.Creds
	f.mu.Unlock()
	_, err := env.Sink.Ingest(ctx, model.Observation{DeliveryID: "d1", ObjectID: "o1", Kind: model.KindMail, Summary: "hi"})
	if err != nil {
		return err
	}
	_ = env.Sink.SaveCursor(ctx, "c1")
	env.Sink.OK(ctx)
	<-ctx.Done()
	return nil
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestSupervisorRestartsWithBackoffAndStopsWhenDisabled(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	_ = st.SetCreds(ctx, "imap:mbox", []byte(`{"k":1}`))
	f := &fake{failN: 2, panicN: 1}
	sup := New(st, pipeline.New(st, rules.Policy{}), map[string]Factory{"imap": func([]byte) (Connector, error) { return f, nil }})
	sup.MinBackoff, sup.MaxBackoff, sup.Every = time.Millisecond, 5*time.Millisecond, 10*time.Millisecond

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { sup.Run(runCtx); close(done) }()

	time.Sleep(50 * time.Millisecond)
	if f.runs.Load() != 0 {
		t.Fatal("a disabled account ran")
	}
	_ = st.SetEnabled(ctx, "imap:mbox", true)
	waitFor(t, "a healthy run", func() bool {
		a, _ := st.Account(ctx, "imap:mbox")
		return a.Cursor == "c1" && !a.LastOK.IsZero() && a.LastError == ""
	})
	if f.runs.Load() != 4 {
		t.Fatalf("runs %d, want 1 panic + 2 failures + 1 success", f.runs.Load())
	}
	items, _ := st.Items(ctx, store.ListOpen, time.Now())
	if len(items) != 1 || items[0].Source != "imap" || items[0].AccountID != "imap:mbox" {
		t.Fatalf("sink did not stamp source and account: %+v", items)
	}

	_ = st.SetEnabled(ctx, "imap:mbox", false)
	waitFor(t, "stop", func() bool { return !sup.Running("imap:mbox") })
	cancel()
	<-done
}

func TestSupervisorRestartsOnCredsChange(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	_ = st.SetCreds(ctx, "imap:mbox", []byte(`{"v":1}`))
	_ = st.SetEnabled(ctx, "imap:mbox", true)
	f := &fake{}
	sup := New(st, pipeline.New(st, rules.Policy{}), map[string]Factory{"imap": func([]byte) (Connector, error) { return f, nil }})
	sup.Every = 10 * time.Millisecond
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go sup.Run(runCtx)
	waitFor(t, "first run", func() bool { return f.runs.Load() == 1 })
	_ = st.SetCreds(ctx, "imap:mbox", []byte(`{"v":2}`))
	waitFor(t, "restart with new creds", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return string(f.creds) == `{"v":2}`
	})
}

func TestUnknownSourceIsReportedNotRun(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	_ = st.SetCreds(ctx, "carrier:pigeon", []byte(`{}`))
	_ = st.SetEnabled(ctx, "carrier:pigeon", true)
	sup := New(st, pipeline.New(st, rules.Policy{}), map[string]Factory{})
	sup.Every = 10 * time.Millisecond
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go sup.Run(runCtx)
	waitFor(t, "error recorded", func() bool {
		a, _ := st.Account(ctx, "carrier:pigeon")
		return a.LastError != ""
	})
}

func TestHealthNamesStaleKindsOnly(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	_ = st.SetCreds(ctx, "imap:work-secret-org", []byte(`{}`))
	_ = st.SetEnabled(ctx, "imap:work-secret-org", true)
	sup := New(st, pipeline.New(st, rules.Policy{}), nil)
	sup.started = time.Now().Add(-time.Hour)
	ok, stale := sup.Health(ctx)
	if ok || len(stale) != 1 || stale[0] != "mail" {
		t.Fatalf("health %v %v", ok, stale)
	}
	_ = st.MarkOK(ctx, "imap:work-secret-org", time.Now())
	if ok, stale := sup.Health(ctx); !ok || len(stale) != 0 {
		t.Fatalf("after ok: %v %v", ok, stale)
	}
}
