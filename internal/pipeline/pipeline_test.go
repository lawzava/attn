package pipeline

import (
	"bytes"
	"context"
	"encoding/base64"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/rules"
	"github.com/lawzava/attn/internal/scorer"
	"github.com/lawzava/attn/internal/seal"
	"github.com/lawzava/attn/internal/store"
)

var t0 = time.Date(2026, 10, 27, 9, 0, 0, 0, time.UTC)

type recorder struct {
	mu    sync.Mutex
	items []int64
}

func (r *recorder) Notify(_ context.Context, it model.Item) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items = append(r.items, it.ID)
}

func newTest(t *testing.T) (*Pipeline, *store.Store) {
	t.Helper()
	s, _ := seal.New(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32)))
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"), s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	p := New(st, rules.Policy{})
	p.Now = func() time.Time { return t0 }
	return p, st
}

func mail(id, summary, link string) model.Observation {
	return model.Observation{Source: "imap", AccountID: "imap:mbox", DeliveryID: id, ObjectID: id,
		SourceState: model.StateNew, Kind: model.KindMail, Summary: summary, Link: link, OccurredAt: t0}
}

func TestIngestValidatesAndCleansLinks(t *testing.T) {
	p, st := newTest(t)
	ctx := context.Background()
	if _, err := p.Ingest(ctx, model.Observation{Source: "imap", AccountID: "imap:mbox"}); err == nil {
		t.Fatal("observation without delivery id accepted")
	}
	r, err := p.Ingest(ctx, mail("1", "hello", "javascript:alert(1)"))
	if err != nil {
		t.Fatal(err)
	}
	it, _ := st.Item(ctx, r.ItemID)
	if it.Link != "" {
		t.Fatalf("hostile link stored: %q", it.Link)
	}
	r, _ = p.Ingest(ctx, mail("2", "hello", "https://example.com/m/2"))
	it, _ = st.Item(ctx, r.ItemID)
	if it.Link != "https://example.com/m/2" {
		t.Fatalf("good link dropped: %q", it.Link)
	}
}

func TestMissedHeartbeatRaisesOnceAndResolvesOnArrival(t *testing.T) {
	p, st := newTest(t)
	ctx := context.Background()
	expect := map[string]time.Duration{"vps-backup": 26 * time.Hour}

	if err := p.CheckHeartbeats(ctx, expect, t0); err != nil { // baseline
		t.Fatal(err)
	}
	if items, _ := st.Items(ctx, store.ListOpen, t0); len(items) != 0 {
		t.Fatal("heartbeat reported missed at baseline")
	}
	late := t0.Add(27 * time.Hour)
	_ = p.CheckHeartbeats(ctx, expect, late)
	_ = p.CheckHeartbeats(ctx, expect, late.Add(time.Minute))
	items, _ := st.Items(ctx, store.ListOpen, late)
	if len(items) != 1 || items[0].Kind != model.KindHeartbeatMissed || items[0].Count != 1 {
		t.Fatalf("missed heartbeat items: %+v", items)
	}
	if _, err := p.Heartbeat(ctx, "vps:default", "vps-backup", "hb-1", late.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if items, _ := st.Items(ctx, store.ListOpen, late); len(items) != 0 {
		t.Fatalf("heartbeat arrival did not resolve: %+v", items)
	}
	// Fresh again: no new item.
	_ = p.CheckHeartbeats(ctx, expect, late.Add(2*time.Hour))
	if items, _ := st.Items(ctx, store.ListOpen, late); len(items) != 0 {
		t.Fatal("heartbeat re-raised right after arriving")
	}
}

type fixedScorer struct{ out scorer.Output }

func (f fixedScorer) Score(context.Context, scorer.Input) (scorer.Output, bool, error) {
	return f.out, true, nil
}

func TestScorerShadowAndApplyStayWithinBounds(t *testing.T) {
	ctx := context.Background()
	loud := fixedScorer{scorer.Output{Score: 0.99, Reason: "boss", Severity: model.Urgent}}

	p, st := newTest(t)
	p.Scorer, p.ScorerMode = loud, scorer.Shadow
	r, _ := p.Ingest(ctx, mail("1", "x", ""))
	it, _ := st.Item(ctx, r.ItemID)
	if it.Severity != model.FYI || it.Score == nil || *it.Score != 0.99 || it.ScoreReason != "boss" {
		t.Fatalf("shadow: %+v", it)
	}

	p, st = newTest(t)
	p.Scorer, p.ScorerMode = loud, scorer.Apply
	r, _ = p.Ingest(ctx, mail("1", "x", ""))
	it, _ = st.Item(ctx, r.ItemID)
	if it.Severity != model.Attention { // mail ceiling
		t.Fatalf("apply exceeded the ceiling: %s", it.Severity)
	}
	if it.Visibility != model.Private {
		t.Fatal("scorer changed visibility")
	}
}

func TestUrgentItemsNotifyOnce(t *testing.T) {
	p, _ := newTest(t)
	rec := &recorder{}
	p.Notifier = rec
	ctx := context.Background()
	soon := model.Observation{Source: "gcal", AccountID: "gcal:work", DeliveryID: "soon:e1", ObjectID: "e1",
		SourceState: model.StateNew, Kind: model.KindEventSoon, OccurredAt: t0}
	_, _ = p.Ingest(ctx, soon)
	soon.DeliveryID = "soon:e1:again"
	_, _ = p.Ingest(ctx, soon)
	_, _ = p.Ingest(ctx, mail("1", "x", ""))
	p.Wait()
	if len(rec.items) != 1 {
		t.Fatalf("notified %d times", len(rec.items))
	}
}

// A heartbeat whose observation committed but whose last_seen update did not
// (a crash between the two) is repaired by the sender's retry.
func TestHeartbeatRetryRepairsLastSeen(t *testing.T) {
	p, st := newTest(t)
	ctx := context.Background()
	at := t0.Add(time.Hour)
	_ = st.EnsureHeartbeat(ctx, "vps-backup", t0)
	if _, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: "hb-9",
		SourceState: model.StateOK, CorrelationKeys: []string{"heartbeat:vps-backup"}}); err != nil {
		t.Fatal(err)
	}
	res, err := p.Heartbeat(ctx, "vps:default", "vps-backup", "hb-9", at)
	if err != nil || !res.Duplicate {
		t.Fatalf("retry: %+v %v", res, err)
	}
	hb, _ := st.Heartbeats(ctx)
	if !hb["vps-backup"].Equal(at) {
		t.Fatalf("last_seen %v, want %v", hb["vps-backup"], at)
	}
}
