package pipeline

import (
	"context"
	"testing"

	"github.com/lawzava/attn/internal/model"
)

func TestSeenCannotResolveMergedReferenceItem(t *testing.T) {
	p, st := newTest(t)
	ctx := context.Background()
	o := mail("INBOX/1/2", "subject", "")
	o.OccurrenceKey = "thread/secret@example.com"
	o.CorrelationKeys = []string{"imap:INBOX/1/2"}
	o.MailMessageID = "secret@example.com"
	r, err := p.Ingest(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: "a", ObjectID: "a", Refs: []string{"MAIL:<secret@EXAMPLE.COM>"}})
	if err != nil || merged.Created || merged.ItemID != r.ItemID {
		t.Fatalf("native mail did not merge: %+v %v", merged, err)
	}
	if err := st.Ack(ctx, r.ItemID, t0); err != nil {
		t.Fatal(err)
	}
	o.DeliveryID = "seen"
	o.SourceState = model.StateSeen
	o.Refs = nil
	res, err := p.Ingest(ctx, o)
	if err != nil || len(res.Resolved) != 0 {
		t.Fatalf("seen: %+v %v", res, err)
	}
	it, _ := st.Item(ctx, r.ItemID)
	if it.State != model.ItemAcked {
		t.Fatalf("seen mutated ref item: %+v", it)
	}
	o.DeliveryID = "moved"
	o.SourceState = model.StateMoved
	res, err = p.Ingest(ctx, o)
	if err != nil || len(res.Resolved) != 0 {
		t.Fatalf("UID-only moved must defer to reference checker: %+v %v", res, err)
	}
}

func TestNativeDonetickReconcileCannotResolveReferenceItem(t *testing.T) {
	p, st := newTest(t)
	ctx := context.Background()
	o := model.Observation{Source: "donetick", AccountID: "donetick:home", DeliveryID: "due", ObjectID: "chore/12/1", CorrelationKeys: []string{"ref:donetick:12"}}
	r, err := p.Ingest(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: "alert", ObjectID: "alert", Refs: []string{"donetick:12"}}); err != nil {
		t.Fatal(err)
	}
	o.DeliveryID = "no-longer-overdue"
	o.SourceState = model.StateDone
	if _, err := p.Ingest(ctx, o); err != nil {
		t.Fatal(err)
	}
	it, err := st.Item(ctx, r.ItemID)
	if err != nil || it.State != model.ItemOpen {
		t.Fatalf("shortcut resolved reference: %+v %v", it, err)
	}
}
