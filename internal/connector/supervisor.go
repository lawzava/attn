// Package connector supervises one goroutine per enabled source account.
//
// Each run gets the account's decrypted credentials, its persisted cursor, a
// rate budget and a sink. A run that fails or panics is restarted with
// exponential backoff and jitter; disabling an account or changing its
// credentials stops or restarts its run within one reconcile tick.
package connector

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"sort"
	"sync"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/pipeline"
	"github.com/lawzava/attn/internal/ratelimit"
	"github.com/lawzava/attn/internal/store"
)

// Connector polls or streams one source account until ctx ends. Returning
// an error asks the supervisor to restart it after a backoff. A connector
// must resume from env.Cursor and catch up on anything missed.
type Connector interface {
	Run(ctx context.Context, env Env) error
}

// Factory builds a connector from an account's credentials JSON.
type Factory func(creds []byte) (Connector, error)

// Sink is a connector's only way to write.
type Sink interface {
	// Ingest commits an observation; acknowledge upstream only after it returns nil.
	Ingest(ctx context.Context, o model.Observation) (store.Result, error)
	SaveCursor(ctx context.Context, cursor string) error
	// OK records a successful sync for staleness reporting.
	OK(ctx context.Context)
	// OpenObjects lists object ids behind this account's unresolved items.
	OpenObjects(ctx context.Context) ([]string, error)
}

// Env is what a run receives.
type Env struct {
	Account store.Account
	Creds   []byte
	Sink    Sink
	// Budget throttles upstream calls; call Wait before each request.
	Budget *Budget
	// Kick fires when something (a webhook) asks for an immediate refetch.
	Kick <-chan struct{}
	Now  func() time.Time
}

// Budget is a per-account request allowance.
type Budget struct {
	l   *ratelimit.Limiter
	key string
}

// Wait blocks until a request may be made or ctx ends.
func (b *Budget) Wait(ctx context.Context) error {
	if !b.l.Wait(b.key, ctx.Done()) {
		return ctx.Err()
	}
	return nil
}

// Kinds names a source for health reports without naming the account.
var Kinds = map[string]string{"imap": "mail", "gcal": "calendar", "caldav": "calendar", "ics": "calendar",
	"slack": "slack", "donetick": "chores", "telegram": "telegram"}

// StaleAfter is how long a source may go without a successful sync.
var StaleAfter = map[string]time.Duration{"imap": 40 * time.Minute, "gcal": 20 * time.Minute,
	"caldav": 20 * time.Minute, "ics": 20 * time.Minute,
	"slack": 15 * time.Minute, "donetick": 5 * time.Minute, "telegram": 15 * time.Minute}

// Supervisor runs connectors for enabled accounts.
type Supervisor struct {
	st        *store.Store
	p         *pipeline.Pipeline
	factories map[string]Factory
	budget    *ratelimit.Limiter

	Every      time.Duration // reconcile interval
	MinBackoff time.Duration
	MaxBackoff time.Duration

	mu      sync.Mutex
	runs    map[string]*run
	kicks   map[string]chan struct{}
	started time.Time
	wg      sync.WaitGroup
}

type run struct {
	cancel    context.CancelFunc
	credsHash [32]byte
	done      chan struct{}
}

// New returns a supervisor. factories maps a source (the part of the
// account id before the colon) to its connector.
func New(st *store.Store, p *pipeline.Pipeline, factories map[string]Factory) *Supervisor {
	return &Supervisor{st: st, p: p, factories: factories, budget: ratelimit.New(2, 20),
		Every: 30 * time.Second, MinBackoff: 5 * time.Second, MaxBackoff: 15 * time.Minute,
		runs: map[string]*run{}, kicks: map[string]chan struct{}{}, started: time.Now()}
}

// Kick asks every running connector of a source to refetch now.
func (s *Supervisor) Kick(source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, ch := range s.kicks {
		if src, _, err := store.SplitAccountID(id); err == nil && src == source {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}

// Running reports whether an account's connector is running.
func (s *Supervisor) Running(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.runs[id]
	return ok
}

// Run reconciles until ctx ends, then stops every connector.
func (s *Supervisor) Run(ctx context.Context) {
	t := time.NewTicker(s.Every)
	defer t.Stop()
	for {
		s.reconcile(ctx)
		select {
		case <-ctx.Done():
			s.mu.Lock()
			for _, r := range s.runs {
				r.cancel()
			}
			s.mu.Unlock()
			s.wg.Wait()
			return
		case <-t.C:
		}
	}
}

func (s *Supervisor) reconcile(ctx context.Context) {
	accounts, err := s.st.Accounts(ctx)
	if err != nil {
		log.Printf("supervisor: list accounts: %v", err)
		return
	}
	want := map[string]bool{}
	for _, a := range accounts {
		// GitHub accounts are read only by the reference checker, not by a
		// native observation connector. Its per-scheme status is on Sources.
		if a.Source == "github" {
			continue
		}
		if !a.Enabled {
			continue
		}
		want[a.ID] = true
		creds, err := s.st.Creds(ctx, a.ID)
		if err != nil {
			log.Printf("supervisor: %s: credentials unreadable", a.ID)
			continue
		}
		h := sha256.Sum256(creds)
		s.mu.Lock()
		r, running := s.runs[a.ID]
		s.mu.Unlock()
		if running && r.credsHash == h {
			continue
		}
		if running {
			log.Printf("supervisor: %s: credentials changed, restarting", a.ID)
			s.stop(a.ID)
		}
		s.start(ctx, a, creds, h)
	}
	s.mu.Lock()
	var stale []string
	for id := range s.runs {
		if !want[id] {
			stale = append(stale, id)
		}
	}
	s.mu.Unlock()
	for _, id := range stale {
		log.Printf("supervisor: %s: disabled, stopping", id)
		s.stop(id)
	}
}

func (s *Supervisor) stop(id string) {
	s.mu.Lock()
	r, ok := s.runs[id]
	s.mu.Unlock()
	if !ok {
		return
	}
	r.cancel()
	<-r.done
}

func (s *Supervisor) start(parent context.Context, a store.Account, creds []byte, h [32]byte) {
	ctx, cancel := context.WithCancel(parent)
	r := &run{cancel: cancel, credsHash: h, done: make(chan struct{})}
	kick := make(chan struct{}, 1)
	s.mu.Lock()
	s.runs[a.ID] = r
	s.kicks[a.ID] = kick
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer close(r.done)
		defer func() {
			s.mu.Lock()
			if s.runs[a.ID] == r {
				delete(s.runs, a.ID)
				delete(s.kicks, a.ID)
			}
			s.mu.Unlock()
		}()
		s.loop(ctx, a, creds, kick)
	}()
}

// loop runs one account's connector with backoff until ctx ends.
func (s *Supervisor) loop(ctx context.Context, a store.Account, creds []byte, kick chan struct{}) {
	factory, ok := s.factories[a.Source]
	if !ok {
		_ = s.st.MarkError(ctx, a.ID, "no connector for source "+a.Source, time.Now())
		<-ctx.Done()
		return
	}
	backoff := s.MinBackoff
	for ctx.Err() == nil {
		started := time.Now()
		err := s.once(ctx, factory, a, creds, kick)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("connector stopped")
		}
		log.Printf("connector %s: %v", a.ID, err)
		_ = s.st.MarkError(context.WithoutCancel(ctx), a.ID, err.Error(), time.Now())
		if time.Since(started) > s.MaxBackoff {
			backoff = s.MinBackoff // it ran fine for a while; start the ladder again
		}
		// Full jitter: anywhere between half and all of the current step.
		wait := backoff/2 + time.Duration(rand.Int64N(int64(backoff/2)+1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		backoff = min(backoff*2, s.MaxBackoff)
	}
}

func (s *Supervisor) once(ctx context.Context, factory Factory, a store.Account, creds []byte, kick chan struct{}) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	c, err := factory(creds)
	if err != nil {
		return fmt.Errorf("configure: %w", err)
	}
	// Re-read the cursor: a previous run may have advanced it.
	if cur, err := s.st.Account(ctx, a.ID); err == nil {
		a = cur
	}
	return c.Run(ctx, Env{Account: a, Creds: creds, Sink: &sink{s: s, account: a.ID, source: a.Source},
		Budget: &Budget{l: s.budget, key: a.ID}, Kick: kick, Now: time.Now})
}

type sink struct {
	s       *Supervisor
	account string
	source  string
}

// Ingest stamps the account's identity on o, so a connector cannot write
// into another account.
func (k *sink) Ingest(ctx context.Context, o model.Observation) (store.Result, error) {
	o.Source, o.AccountID = k.source, k.account
	return k.s.p.Ingest(ctx, o)
}

func (k *sink) SaveCursor(ctx context.Context, cursor string) error {
	return k.s.st.SaveCursor(ctx, k.account, cursor)
}

func (k *sink) OK(ctx context.Context) {
	if err := k.s.st.MarkOK(ctx, k.account, time.Now()); err != nil {
		log.Printf("connector %s: mark ok: %v", k.account, err)
	}
}

func (k *sink) OpenObjects(ctx context.Context) ([]string, error) {
	return k.s.st.OpenObjects(ctx, k.account)
}

// Health reports enabled sources that have not synced recently. It names
// source kinds only, never account labels, so it is safe for the household feed.
func (s *Supervisor) Health(ctx context.Context) (bool, []string) {
	accounts, err := s.st.Accounts(ctx)
	if err != nil {
		return false, []string{"attn"}
	}
	now := time.Now()
	seen := map[string]bool{}
	for _, a := range accounts {
		if a.Source == "github" {
			continue
		}
		if !a.Enabled {
			continue
		}
		limit, ok := StaleAfter[a.Source]
		if !ok {
			limit = 30 * time.Minute
		}
		// Give a fresh start one window before calling a source stale.
		if now.Sub(s.started) < limit {
			continue
		}
		if a.LastOK.IsZero() || now.Sub(a.LastOK) > limit {
			kind := Kinds[a.Source]
			if kind == "" {
				kind = "other"
			}
			seen[kind] = true
		}
	}
	stale := make([]string, 0, len(seen))
	for k := range seen {
		stale = append(stale, k)
	}
	sort.Strings(stale)
	return len(stale) == 0, stale
}

// NewBudget returns a standalone budget, for tests and tools.
func NewBudget(rate, burst float64, key string) *Budget {
	return &Budget{l: ratelimit.New(rate, burst), key: key}
}
