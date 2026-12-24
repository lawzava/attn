// Package connectortest runs connectors against a real store in tests.
package connectortest

import (
	"bytes"
	"context"
	"encoding/base64"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/connector"
	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/pipeline"
	"github.com/lawzava/attn/internal/rules"
	"github.com/lawzava/attn/internal/seal"
	"github.com/lawzava/attn/internal/store"
)

// Sink is a connector.Sink over a temporary store.
type Sink struct {
	Store   *store.Store
	P       *pipeline.Pipeline
	Source  string
	Account string
	Now     func() time.Time // Set before calling Env to share a clock with Open.

	mu     sync.Mutex
	cursor string
	oks    int
}

// New returns a sink for one account, e.g. ("imap", "imap:mbox").
func New(t *testing.T, source, account string) *Sink {
	t.Helper()
	s, _ := seal.New(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)))
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"), s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &Sink{Store: st, P: pipeline.New(st, rules.Policy{}), Source: source, Account: account, Now: time.Now}
}

// Ingest implements connector.Sink.
func (s *Sink) Ingest(ctx context.Context, o model.Observation) (store.Result, error) {
	o.Source, o.AccountID = s.Source, s.Account
	return s.P.Ingest(ctx, o)
}

// SaveCursor implements connector.Sink.
func (s *Sink) SaveCursor(_ context.Context, c string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cursor = c
	return nil
}

// OK implements connector.Sink.
func (s *Sink) OK(context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.oks++
}

// OpenObjects implements connector.Sink.
func (s *Sink) OpenObjects(ctx context.Context) ([]string, error) {
	return s.Store.OpenObjects(ctx, s.Account)
}

// Cursor returns the last saved cursor.
func (s *Sink) Cursor() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cursor
}

// OKs counts successful sync reports.
func (s *Sink) OKs() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.oks
}

// Env builds a run environment with the given cursor and a fast budget.
func (s *Sink) Env(cursor string, kick <-chan struct{}) connector.Env {
	return connector.Env{Account: store.Account{ID: s.Account, Source: s.Source, Cursor: cursor},
		Sink: s, Budget: connector.NewBudget(100, 100, s.Account), Kick: kick, Now: s.Now}
}

// Open lists open items.
func (s *Sink) Open(t *testing.T) []model.Item {
	t.Helper()
	items, err := s.Store.Items(context.Background(), store.ListOpen, s.Now())
	if err != nil {
		t.Fatal(err)
	}
	return items
}

// Eventually polls cond until it holds or five seconds pass.
func Eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// LogBuffer captures log output safely while servers in the test still log.
type LogBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *LogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

// String returns everything written so far.
func (b *LogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
