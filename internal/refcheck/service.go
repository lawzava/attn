// Package refcheck resolves source references only after explicit upstream
// evidence. Failures are unknown, never an inferred completion.
package refcheck

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/lawzava/attn/internal/connector"
	"github.com/lawzava/attn/internal/connector/donetick"
	"github.com/lawzava/attn/internal/connector/githubc"
	"github.com/lawzava/attn/internal/connector/imapc"
	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/pipeline"
	"github.com/lawzava/attn/internal/ref"
	"github.com/lawzava/attn/internal/store"
)

type Check func(context.Context, ref.Ref, time.Time) ref.Result

type Service struct {
	Store                    *store.Store
	Pipeline                 *pipeline.Pipeline
	Checkers                 map[string]Check
	MaxPerPass, MaxPerSource int
	Timeout                  time.Duration
	mu                       sync.Mutex
	after                    string
	budgets                  map[string]*connector.Budget
}

func New(st *store.Store, p *pipeline.Pipeline) *Service {
	return &Service{Store: st, Pipeline: p, MaxPerPass: 60, MaxPerSource: 20, Timeout: 20 * time.Second,
		budgets: map[string]*connector.Budget{
			"mail":     connector.NewBudget(1, 2, "refs:mail"),
			"donetick": connector.NewBudget(1, 2, "refs:donetick"),
			"github":   connector.NewBudget(1, 2, "refs:github"),
		}}
}

// Run owns the checker lifetime and stops in-flight reads on shutdown.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		// Pass errors are storage failures only. Upstream error text and
		// locators must never reach logs or the status table.
		if err := s.Pass(ctx, time.Now()); err != nil && ctx.Err() == nil {
			log.Print("reference checks: storage operation failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Pass uses keyset pagination so a large backlog cannot starve later refs.
// The per-source quota stops before advancing past an unchecked reference.
func (s *Service) Pass(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	passCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	list, err := s.Store.OpenRefsAfter(passCtx, s.after, s.MaxPerPass)
	if err != nil {
		return err
	}
	if len(list) == 0 && s.after != "" {
		s.after = ""
		list, err = s.Store.OpenRefsAfter(passCtx, "", s.MaxPerPass)
		if err != nil {
			return err
		}
	}
	count := map[string]int{}
	ok := map[string]bool{}
	for _, target := range list {
		scheme := target.Ref.Scheme
		if passCtx.Err() != nil || count[scheme] >= s.MaxPerSource {
			break
		}
		count[scheme]++
		if count[scheme] == 1 {
			ok[scheme] = true
		}
		check := s.check
		if s.Checkers != nil {
			check = s.Checkers[scheme]
		}
		out := ref.Result{Outcome: ref.Unknown}
		if check != nil {
			cctx, stop := context.WithTimeout(passCtx, s.Timeout)
			out = check(cctx, target.Ref, target.CreatedAt)
			if cctx.Err() != nil {
				out = ref.Result{Outcome: ref.Unknown}
			}
			stop()
		}
		s.after = target.Key
		if out.Absent {
			// Mixed keys may complete only the attachments that were previously
			// seen. Unseen attachments retain unknown status and no item changes.
			if len(target.SeenSnapshot) != len(target.Snapshot) {
				ok[scheme] = false
			}
			target.Snapshot = target.SeenSnapshot
			if len(target.Snapshot) == 0 {
				continue
			}
			out.Outcome = ref.Done
		}
		if out.Outcome != ref.Done && out.Outcome != ref.Open {
			ok[scheme] = false
			continue
		}
		if out.Outcome == ref.Open {
			if err := s.Store.MarkRefOpen(passCtx, target, now); err != nil {
				return err
			}
			continue
		}
		hash := sha256.Sum256([]byte(target.Key))
		id := fmt.Sprintf("check/%x/%d", hash[:], now.UnixNano())
		if _, err := s.Pipeline.Ingest(passCtx, model.Observation{
			Source: "attn", AccountID: "attn:refs", DeliveryID: id, ObjectID: fmt.Sprintf("ref/%x", hash[:]),
			SourceState: model.StateDone, OccurredAt: now, Refs: []string{target.Ref.String()}, RefSnapshot: target.Snapshot,
		}); err != nil {
			return err
		}
	}
	for scheme, good := range ok {
		if err := s.Store.MarkRefStatus(ctx, scheme, good, now); err != nil {
			return err
		}
	}
	return nil
}

// check reuses enabled existing accounts. Mail absence and Donetick deletion
// require every configured account to agree; GitHub identities are global,
// so an authorized response is sufficient even if another token lacks access.
func (s *Service) check(ctx context.Context, r ref.Ref, created time.Time) ref.Result {
	source := map[string]string{"mail": "imap", "donetick": "donetick", "github": "github"}[r.Scheme]
	budget := s.budgets[r.Scheme]
	if source == "" || budget == nil {
		return ref.Result{Outcome: ref.Unknown}
	}
	accounts, err := s.Store.Accounts(ctx)
	if err != nil {
		return ref.Result{Outcome: ref.Unknown}
	}
	var enabled []store.Account
	for _, a := range accounts {
		if a.Source == source && a.Enabled {
			enabled = append(enabled, a)
		}
	}
	if len(enabled) == 0 || len(enabled) > 8 {
		return ref.Result{Outcome: ref.Unknown}
	}
	unknown, done, absent := false, false, false
	for _, a := range enabled {
		raw, err := s.Store.Creds(ctx, a.ID)
		if err != nil {
			unknown = true
			continue
		}
		out := ref.Result{Outcome: ref.Unknown}
		switch r.Scheme {
		case "mail":
			out = imapc.Reference(ctx, raw, r.Locator, budget.Wait)
		case "donetick":
			if c, err := donetick.New(raw); err == nil {
				out = c.(*donetick.Conn).Reference(ctx, r.Locator, created, budget.Wait)
			}
		case "github":
			if c, err := githubc.New(raw); err == nil {
				out.Outcome = c.Reference(ctx, r.Locator, budget.Wait)
			}
		}
		if out.Absent {
			absent = true
			continue
		}
		switch out.Outcome {
		case ref.Open:
			return ref.Result{Outcome: ref.Open}
		case ref.Done:
			done = true
		default:
			unknown = true
		}
	}
	if (done || absent) && (!unknown || r.Scheme == "github") {
		if absent {
			return ref.Result{Outcome: ref.Unknown, Absent: true}
		}
		return ref.Result{Outcome: ref.Done}
	}
	return ref.Result{Outcome: ref.Unknown}
}
