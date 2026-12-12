// Package pipeline runs one observation through validation, rules,
// correlation and storage, then the optional scorer and push notifier.
package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/ref"
	"github.com/lawzava/attn/internal/rules"
	"github.com/lawzava/attn/internal/safelink"
	"github.com/lawzava/attn/internal/scorer"
	"github.com/lawzava/attn/internal/store"
)

// Notifier pushes a new urgent item somewhere the owner will see it.
type Notifier interface {
	Notify(ctx context.Context, it model.Item)
}

// Pipeline ingests observations. Its zero value is not usable; call New.
type Pipeline struct {
	Store      *store.Store
	Policy     rules.Policy
	Scorer     scorer.Scorer
	ScorerMode scorer.Mode
	Notifier   Notifier
	Now        func() time.Time

	wg sync.WaitGroup
}

// New returns a pipeline with the no-op scorer switched off.
func New(st *store.Store, p rules.Policy) *Pipeline {
	return &Pipeline{Store: st, Policy: p, Scorer: scorer.Noop{}, ScorerMode: scorer.Off, Now: time.Now}
}

// Wait blocks until background notifications finish.
func (p *Pipeline) Wait() { p.wg.Wait() }

func validate(o *model.Observation, now time.Time) error {
	if _, err := ref.Normalize(o.Refs); err != nil {
		return err
	}
	var missing []string
	for name, v := range map[string]string{"source": o.Source, "account": o.AccountID, "delivery id": o.DeliveryID} {
		if strings.TrimSpace(v) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("observation lacks %s", strings.Join(missing, ", "))
	}
	if o.ObjectID == "" {
		o.ObjectID = o.DeliveryID
	}
	if o.OccurredAt.IsZero() {
		o.OccurredAt = now
	}
	if o.SourceState == "" {
		o.SourceState = model.StateNew
	}
	o.Link = safelink.Clean(o.Link)
	o.Summary = model.Truncate(strings.Join(strings.Fields(o.Summary), " "), model.MaxSummary)
	o.Actor = model.Truncate(strings.Join(strings.Fields(o.Actor), " "), 120)
	return nil
}

// Ingest stores o and applies the rules. It returns only after the commit,
// so a caller may acknowledge its source once err is nil.
func (p *Pipeline) Ingest(ctx context.Context, o model.Observation) (store.Result, error) {
	now := p.Now()
	if err := validate(&o, now); err != nil {
		return store.Result{}, err
	}
	d := p.Policy.Decide(o)
	res, err := p.Store.Apply(ctx, o, d, now)
	if err != nil {
		return res, fmt.Errorf("apply %s/%s: %w", o.Source, o.AccountID, err)
	}
	if res.Duplicate {
		return res, nil
	}
	log.Printf("ingest source=%s account=%s state=%s item=%d created=%t resolved=%d",
		o.Source, o.AccountID, o.SourceState, res.ItemID, res.Created, len(res.Resolved))
	if res.ItemID == 0 {
		return res, nil
	}
	if p.ScorerMode == scorer.Shadow || p.ScorerMode == scorer.Apply {
		p.score(ctx, res.ItemID, o.AccountID)
	}
	if res.Created && p.Notifier != nil {
		it, err := p.Store.Item(ctx, res.ItemID)
		if err == nil && it.Severity == model.Urgent {
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				nctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				p.Notifier.Notify(nctx, it)
			}()
		}
	}
	return res, nil
}

// score asks the scorer about an item. Failures only log: a scorer is advisory.
func (p *Pipeline) score(ctx context.Context, id int64, account string) {
	it, err := p.Store.Item(ctx, id)
	if err != nil {
		log.Printf("score item=%d: %v", id, err)
		return
	}
	out, ok, err := p.Scorer.Score(ctx, scorer.Input{Kind: it.Kind, Severity: it.Severity, Reason: it.Reason,
		Actor: it.Actor, Summary: it.Summary, Count: it.Count})
	if err != nil || !ok {
		if err != nil {
			log.Printf("score item=%d: scorer failed", id)
		}
		return
	}
	var sev model.Severity
	if p.ScorerMode == scorer.Apply && out.Severity.Valid() {
		floor, ceiling := rules.Bounds(it.Kind)
		sev = model.Clamp(out.Severity, floor, ceiling)
		if c, ok := p.Policy.Ceilings[account]; ok {
			sev = model.Clamp(sev, "", c)
		}
	}
	if err := p.Store.SetScore(ctx, id, out.Score, out.Reason, sev); err != nil {
		log.Printf("score item=%d: %v", id, err)
	}
}

// heartbeatAccount is the synthetic account missed-heartbeat items belong to.
const heartbeatAccount = "attn:heartbeat"

// Heartbeat records a success heartbeat from a producer and resolves any
// missed-heartbeat item for it.
func (p *Pipeline) Heartbeat(ctx context.Context, account, name, deliveryID string, at time.Time) (store.Result, error) {
	if name == "" {
		return store.Result{}, errors.New("heartbeat has no name")
	}
	res, err := p.Ingest(ctx, model.Observation{
		Source: "vps", AccountID: account, DeliveryID: deliveryID, ObjectID: "heartbeat/" + name,
		OccurredAt: at, SourceState: model.StateOK, CorrelationKeys: []string{"heartbeat:" + name},
	})
	if err != nil {
		return res, err
	}
	// Touch on a duplicate too: a retry repairs a crash between the commit
	// above and this update. last_seen only moves forward.
	return res, p.Store.TouchHeartbeat(ctx, name, at)
}

// CheckHeartbeats raises one item per heartbeat that is overdue. The
// delivery id names the last sighting, so one silence raises one item.
func (p *Pipeline) CheckHeartbeats(ctx context.Context, expect map[string]time.Duration, now time.Time) error {
	for name := range expect {
		if err := p.Store.EnsureHeartbeat(ctx, name, now); err != nil {
			return err
		}
	}
	seen, err := p.Store.Heartbeats(ctx)
	if err != nil {
		return err
	}
	for name, every := range expect {
		last := seen[name]
		if now.Sub(last) <= every {
			continue
		}
		_, err := p.Ingest(ctx, model.Observation{
			Source: "attn", AccountID: heartbeatAccount,
			DeliveryID:      fmt.Sprintf("missed/%s/%d", name, last.Unix()),
			ObjectID:        "heartbeat/" + name,
			OccurrenceKey:   "heartbeat/" + name,
			OccurredAt:      now,
			SourceState:     model.StateNew,
			Kind:            model.KindHeartbeatMissed,
			Summary:         fmt.Sprintf("%s: no heartbeat since %s", name, last.UTC().Format("2006-01-02 15:04 MST")),
			CorrelationKeys: []string{"heartbeat:" + name},
		})
		if err != nil {
			return err
		}
	}
	return nil
}
