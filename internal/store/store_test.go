package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/seal"
)

var t0 = time.Date(2026, 10, 27, 9, 0, 0, 0, time.UTC)

func testSealer(t *testing.T) *seal.Sealer {
	t.Helper()
	s, err := seal.New(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func openTest(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "attn.db"), testSealer(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func slackMsg(delivery, thread, text string) model.Observation {
	return model.Observation{
		Source: "slack", AccountID: "slack:acme", DeliveryID: delivery, ObjectID: "D1/" + delivery,
		OccurrenceKey: "D1/" + thread, OccurredAt: t0, SourceState: model.StateNew,
		Actor: "Casey", Summary: text, Link: "https://acme.slack.com/archives/D1/p1",
	}
}

var raiseDM = model.Decision{Action: model.Raise, Kind: model.KindDM, Severity: model.Attention, Reason: "Slack DM"}

func mustApply(t *testing.T, st *Store, o model.Observation, d model.Decision) Result {
	t.Helper()
	r, err := st.Apply(context.Background(), o, d, t0)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDuplicateDeliveryIsANoOp(t *testing.T) {
	st := openTest(t)
	first := mustApply(t, st, slackMsg("1.1", "1.1", "hi"), raiseDM)
	if first.Duplicate || !first.Created {
		t.Fatalf("first apply: %+v", first)
	}
	again := mustApply(t, st, slackMsg("1.1", "1.1", "hi"), raiseDM)
	if !again.Duplicate || again.Created {
		t.Fatalf("second apply: %+v", again)
	}
	items, _ := st.Items(context.Background(), ListOpen, t0)
	if len(items) != 1 || items[0].Count != 1 {
		t.Fatalf("items: %+v", items)
	}
}

func TestThreadCollapsesIntoOneItemWithCount(t *testing.T) {
	st := openTest(t)
	mustApply(t, st, slackMsg("1.1", "1.1", "first"), raiseDM)
	mustApply(t, st, slackMsg("1.2", "1.1", "second"), raiseDM)
	r := mustApply(t, st, slackMsg("1.3", "1.1", "third"), model.Decision{Action: model.Raise, Kind: model.KindDM, Severity: model.Urgent, Reason: "Slack DM"})
	if r.Created {
		t.Fatal("third message created a new item")
	}
	items, _ := st.Items(context.Background(), ListOpen, t0)
	if len(items) != 1 {
		t.Fatalf("want 1 item, got %d", len(items))
	}
	it := items[0]
	if it.Count != 3 || it.Summary != "third" || it.Severity != model.Urgent {
		t.Fatalf("collapsed item: count=%d summary=%q severity=%s", it.Count, it.Summary, it.Severity)
	}
	// A different thread is a different item.
	mustApply(t, st, slackMsg("2.1", "2.1", "other"), raiseDM)
	items, _ = st.Items(context.Background(), ListOpen, t0)
	if len(items) != 2 {
		t.Fatalf("want 2 items, got %d", len(items))
	}
}

func TestCrossSourceMergeOnlyOnExactKey(t *testing.T) {
	st := openTest(t)
	inv := model.Observation{Source: "gcal", AccountID: "gcal:work", DeliveryID: "e1@1", ObjectID: "e1",
		OccurredAt: t0, SourceState: model.StateNew, Summary: "Planning", CorrelationKeys: []string{"ical:abc@google.com/"}}
	mustApply(t, st, inv, model.Decision{Action: model.Raise, Kind: model.KindInvite, Severity: model.Attention, Reason: "invite"})

	near := model.Observation{Source: "imap", AccountID: "imap:mbox", DeliveryID: "INBOX/1/7", ObjectID: "INBOX/1/7",
		OccurredAt: t0, SourceState: model.StateNew, Summary: "Planning", CorrelationKeys: []string{"ical:abc@google.com/2026"}}
	if r := mustApply(t, st, near, model.Decision{Action: model.Raise, Kind: model.KindMail, Severity: model.FYI, Reason: "mail"}); !r.Created {
		t.Fatal("a similar but different key merged")
	}
	same := near
	same.DeliveryID, same.ObjectID = "INBOX/1/8", "INBOX/1/8"
	same.CorrelationKeys = []string{"ical:abc@google.com/"}
	r := mustApply(t, st, same, model.Decision{Action: model.Raise, Kind: model.KindMail, Severity: model.FYI, Reason: "mail"})
	if r.Created {
		t.Fatal("the exact key did not merge")
	}
	items, _ := st.Items(context.Background(), ListOpen, t0)
	if len(items) != 2 {
		t.Fatalf("want 2 items, got %d", len(items))
	}
}

func TestUpstreamResolutionClosesTheItem(t *testing.T) {
	st := openTest(t)
	mustApply(t, st, slackMsg("1.1", "1.1", "ping"), raiseDM)
	reply := slackMsg("1.2", "1.1", "")
	reply.SourceState = model.StateReplied
	r := mustApply(t, st, reply, model.Decision{Action: model.Resolve})
	if len(r.Resolved) != 1 {
		t.Fatalf("resolved %v", r.Resolved)
	}
	items, _ := st.Items(context.Background(), ListOpen, t0)
	if len(items) != 0 {
		t.Fatalf("open items after reply: %d", len(items))
	}
	// New activity after resolution starts a new item.
	if r := mustApply(t, st, slackMsg("1.3", "1.1", "again"), raiseDM); !r.Created {
		t.Fatal("activity after resolution did not create an item")
	}
}

func TestAckedItemReopensOnNewActivitySnoozedStaysSnoozed(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	r := mustApply(t, st, slackMsg("1.1", "1.1", "a"), raiseDM)
	if err := st.Ack(ctx, r.ItemID, t0); err != nil {
		t.Fatal(err)
	}
	if r2 := mustApply(t, st, slackMsg("1.2", "1.1", "b"), raiseDM); !r2.Reopened {
		t.Fatal("acked item not reopened")
	}
	if err := st.Snooze(ctx, r.ItemID, t0.Add(time.Hour), t0); err != nil {
		t.Fatal(err)
	}
	mustApply(t, st, slackMsg("1.3", "1.1", "c"), raiseDM)
	it, _ := st.Item(ctx, r.ItemID)
	if it.State != model.ItemSnoozed || it.Count != 3 {
		t.Fatalf("after activity while snoozed: %s count %d", it.State, it.Count)
	}
	// The sweep wakes it once the snooze passes.
	if err := st.Sweep(ctx, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	it, _ = st.Item(ctx, r.ItemID)
	if it.State != model.ItemOpen {
		t.Fatalf("after snooze passed: %s", it.State)
	}
}

func TestElapsedSnoozeAppearsOpenBeforeSweep(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	id := mustApply(t, st, slackMsg("1", "1", "hello"), raiseDM).ItemID
	until := t0.Add(time.Hour)
	if err := st.Snooze(ctx, id, until, t0); err != nil {
		t.Fatal(err)
	}
	if items, err := st.Items(ctx, ListParked, until); err != nil || len(items) != 0 {
		t.Errorf("still parked: %d %v", len(items), err)
	}
	if items, err := st.Items(ctx, ListOpen, until); err != nil || len(items) != 1 || items[0].State != model.ItemOpen || !items[0].SnoozedUntil.IsZero() {
		t.Errorf("not open at snooze boundary: %+v %v", items, err)
	}
	if err := st.ReturnToInbox(ctx, id, until); !errors.Is(err, ErrNotFound) {
		t.Errorf("stale return at snooze boundary: %v", err)
	}
}

func TestExpiryBeforeSweep(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	d := raiseDM
	d.ExpiresAt = t0.Add(time.Hour)
	for _, key := range []string{"open", "acked", "snoozed"} {
		id := mustApply(t, st, slackMsg(key, key, key), d).ItemID
		if key == "acked" {
			if err := st.Ack(ctx, id, t0); err != nil {
				t.Fatal(err)
			}
		} else if key == "snoozed" {
			if err := st.Snooze(ctx, id, t0.Add(2*time.Hour), t0); err != nil {
				t.Fatal(err)
			}
		}
	}
	for view, want := range map[ListFilter]int{ListOpen: 1, ListParked: 2} {
		if items, err := st.ItemsByPriority(ctx, view, d.ExpiresAt.Add(-time.Second), d.Severity); err != nil || len(items) != want {
			t.Errorf("before expiry view %d: %d %v", view, len(items), err)
		}
		if items, err := st.Items(ctx, view, d.ExpiresAt); err != nil || len(items) != 0 {
			t.Errorf("at expiry view %d: %d %v", view, len(items), err)
		}
	}
}

func TestSweepExpiresItems(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	d := model.Decision{Action: model.Raise, Kind: model.KindEventSoon, Severity: model.Urgent, Reason: "soon", ExpiresAt: t0.Add(10 * time.Minute)}
	r := mustApply(t, st, slackMsg("1.1", "1.1", "standup"), d)
	_ = st.Sweep(ctx, t0.Add(11*time.Minute))
	it, _ := st.Item(ctx, r.ItemID)
	if it.State != model.ItemResolved {
		t.Fatalf("expired item state %s", it.State)
	}
}

func TestIgnoredObservationKeepsNoContent(t *testing.T) {
	st := openTest(t)
	o := slackMsg("1.1", "1.1", "newsletter body")
	r := mustApply(t, st, o, model.Decision{Action: model.Ignore})
	if r.ItemID != 0 {
		t.Fatal("ignore created an item")
	}
	var n int
	st.db.QueryRow(`SELECT count(*) FROM observations WHERE summary_enc IS NULL AND actor_enc IS NULL AND link_enc IS NULL`).Scan(&n)
	if n != 1 {
		t.Fatal("ignored observation kept content")
	}
	if r := mustApply(t, st, o, model.Decision{Action: model.Ignore}); !r.Duplicate {
		t.Fatal("ignored observation does not dedup")
	}
}

func TestContentIsEncryptedAtRest(t *testing.T) {
	st := openTest(t)
	mustApply(t, st, slackMsg("1.1", "1.1", "the-secret-summary"), raiseDM)
	var actor, summary, link []byte
	st.db.QueryRow(`SELECT actor_enc, summary_enc, link_enc FROM observations`).Scan(&actor, &summary, &link)
	if bytes.Contains(summary, []byte("the-secret-summary")) || bytes.Contains(actor, []byte("Casey")) ||
		len(link) == 0 || bytes.Contains(link, []byte("acme.slack.com")) {
		t.Fatal("plaintext in observations")
	}
}

func TestSummaryIsCapped(t *testing.T) {
	st := openTest(t)
	long := string(bytes.Repeat([]byte("é"), 500))
	r := mustApply(t, st, slackMsg("1.1", "1.1", long), raiseDM)
	it, _ := st.Item(context.Background(), r.ItemID)
	if n := len([]rune(it.Summary)); n > model.MaxSummary {
		t.Fatalf("summary is %d runes", n)
	}
}

func TestItemEventsAreAppendOnly(t *testing.T) {
	st := openTest(t)
	r := mustApply(t, st, slackMsg("1.1", "1.1", "x"), raiseDM)
	_ = st.Ack(context.Background(), r.ItemID, t0)
	var n int
	st.db.QueryRow(`SELECT count(*) FROM item_events WHERE item_id = ?`, r.ItemID).Scan(&n)
	if n < 2 {
		t.Fatalf("want created+acked events, got %d", n)
	}
	if _, err := st.db.Exec(`UPDATE item_events SET event = 'x'`); err == nil {
		t.Error("item_events accepted an UPDATE")
	}
	if _, err := st.db.Exec(`DELETE FROM item_events`); err == nil {
		t.Error("item_events accepted a DELETE")
	}
}
