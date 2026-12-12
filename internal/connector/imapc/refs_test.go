package imapc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/lawzava/attn/internal/connector/connectortest"
	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/ref"
)

func TestMailReferenceDoneOpenUnknown(t *testing.T) {
	addr := startServer(t)
	a := newAdmin(t, addr)
	a.deliver(t, "A <a@b>", "subject", "<Exact@example.com>", "", imap.FlagSeen)
	a.deliver(t, "A <a@b>", "duplicate", "<Exact@example.com>", "", imap.FlagSeen)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if got := Reference(ctx, creds(addr), "Exact@example.com", nil); got != (ref.Result{Outcome: ref.Open}) {
		t.Fatalf("seen is not done: %+v", got)
	}
	if got := Reference(ctx, creds(addr), "missing@example.com", nil); got != (ref.Result{Outcome: ref.Unknown, Absent: true}) {
		t.Fatalf("absent: %+v", got)
	}
	a.move(t, 1)
	if got := Reference(ctx, creds(addr), "Exact@example.com", nil); got != (ref.Result{Outcome: ref.Open}) {
		t.Fatalf("duplicate remains: %+v", got)
	}
	a.move(t, 2)
	if got := Reference(ctx, creds(addr), "Exact@example.com", nil); got != (ref.Result{Outcome: ref.Unknown, Absent: true}) {
		t.Fatalf("moved: %+v", got)
	}
	bad := []byte(`{"host":"127.0.0.1:1","username":"x","password":"y","insecure_plain":true}`)
	if got := Reference(ctx, bad, "Exact@example.com", nil); got != (ref.Result{Outcome: ref.Unknown}) {
		t.Fatalf("network: %+v", got)
	}
	if got := Reference(ctx, []byte(`{}`), "Exact@example.com", nil); got != (ref.Result{Outcome: ref.Unknown}) {
		t.Fatalf("creds: %+v", got)
	}
	a.deliver(t, "A <a@b>", "substring", "<prefixExact@example.comSuffix>", "")
	if got := Reference(ctx, creds(addr), "Exact@example.com", nil); got != (ref.Result{Outcome: ref.Unknown, Absent: true}) {
		t.Fatalf("substring treated as exact match: %+v", got)
	}
	badAuth := strings.Replace(string(creds(addr)), pass, "wrong", 1)
	if got := Reference(ctx, []byte(badAuth), "Exact@example.com", nil); got != (ref.Result{Outcome: ref.Unknown}) {
		t.Fatalf("auth: %+v", got)
	}
}

func TestProtectedNativeMailReconcileDoesNotAppendRepeatedObservations(t *testing.T) {
	addr := startServer(t)
	a := newAdmin(t, addr)
	a.deliver(t, "A <a@b>", "subject", "<Exact@example.com>", "")
	c, err := New(creds(addr))
	if err != nil {
		t.Fatal(err)
	}
	k := c.(*Conn)
	sink := connectortest.New(t, "imap", "imap:fixture")
	ctx := context.Background()
	sel, err := a.c.Select("INBOX", &imap.SelectOptions{ReadOnly: true}).Wait()
	if err != nil {
		t.Fatal(err)
	}
	cur := cursor{validity: sel.UIDValidity}
	env := sink.Env("", nil)
	if err := k.fetchNew(ctx, a.c, env, &cur); err != nil {
		t.Fatal(err)
	}
	open := sink.Open(t)
	if len(open) != 1 {
		t.Fatal(open)
	}
	if refs, err := sink.Store.OpenRefs(ctx, 10); err != nil || len(refs) != 0 {
		t.Fatalf("native mail must not enable checks: %+v %v", refs, err)
	}
	merged, err := sink.P.Ingest(ctx, model.Observation{Source: "vps", AccountID: "vps:fixture", DeliveryID: "alert", Refs: []string{"mail:Exact@example.com"}})
	if err != nil || merged.Created || merged.ItemID != open[0].ID {
		t.Fatalf("native Message-ID merge: %+v %v", merged, err)
	}
	writer := newAdmin(t, addr)
	writer.markSeen(t, 1)
	for _, state := range []string{model.StateSeen, model.StateMoved} {
		if state == model.StateMoved {
			writer.move(t, 1)
		}
		if err := k.reconcile(ctx, a.c, env, cur.validity); err != nil {
			t.Fatal(err)
		}
		before, err := sink.Store.VerifyAll(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := k.reconcile(ctx, a.c, env, cur.validity); err != nil {
			t.Fatal(err)
		}
		after, err := sink.Store.VerifyAll(ctx)
		if err != nil || after.Observations != before.Observations {
			t.Fatalf("repeated %s appended observations: before=%+v after=%+v err=%v", state, before, after, err)
		}
		if open := sink.Open(t); len(open) != 1 || open[0].ID != merged.ItemID {
			t.Fatalf("native %s resolved protected item: %+v", state, open)
		}
	}
}
