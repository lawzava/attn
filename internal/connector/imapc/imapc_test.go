package imapc

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"

	"github.com/lawzava/attn/internal/connector/connectortest"
	"github.com/lawzava/attn/internal/model"
)

const user, pass = "owner@example.org", "app-password"

func startServer(t *testing.T) string {
	t.Helper()
	mem := imapmemserver.New()
	u := imapmemserver.NewUser(user, pass)
	_ = u.Create("INBOX", nil)
	_ = u.Create("Archive", nil)
	mem.AddUser(u)
	srv := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return mem.NewSession(), nil, nil
		},
		InsecureAuth: true,
		Caps:         imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapIMAP4rev2: {}},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

// admin is a second client that plays the mail server's other users.
type admin struct{ c *imapclient.Client }

func newAdmin(t *testing.T, addr string) *admin {
	c, err := imapclient.DialInsecure(addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login(user, pass).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &admin{c}
}

func (a *admin) deliver(t *testing.T, from, subject, msgID, extra string, flags ...imap.Flag) {
	t.Helper()
	raw := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMessage-ID: %s\r\nDate: Tue, 27 Oct 2026 09:00:00 +0200\r\n%s\r\nBODY-SECRET-TEXT\r\n",
		from, user, subject, msgID, extra)
	cmd := a.c.Append("INBOX", int64(len(raw)), &imap.AppendOptions{Flags: flags})
	cmd.Write([]byte(raw))
	cmd.Close()
	if _, err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func (a *admin) markSeen(t *testing.T, uids ...imap.UID) {
	t.Helper()
	if err := a.c.Store(imap.UIDSetNum(uids...), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagSeen}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
}

func (a *admin) move(t *testing.T, uid imap.UID) {
	t.Helper()
	if _, err := a.c.Move(imap.UIDSetNum(uid), "Archive").Wait(); err != nil {
		t.Fatal(err)
	}
}

func creds(addr string) []byte {
	b, _ := json.Marshal(map[string]any{"host": addr, "username": user, "password": pass,
		"insecure_plain": true, "vip": []string{"boss@example.com", "@family.example.org"}})
	return b
}

func run(t *testing.T, sink *connectortest.Sink, addr, cursor string) (stop func()) {
	t.Helper()
	c, err := New(creds(addr))
	if err != nil {
		t.Fatal(err)
	}
	c.(*Conn).reconcileEvery = 150 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		err := c.Run(ctx, sink.Env(cursor, nil))
		if err != nil && ctx.Err() == nil {
			t.Logf("run returned early: %v", err)
		}
		done <- err
	}()
	return func() {
		cancel()
		if err := <-done; err != nil && ctx.Err() == nil {
			t.Errorf("run: %v", err)
		}
	}
}

func bySummary(items []model.Item, s string) *model.Item {
	for i := range items {
		if items[i].Summary == s {
			return &items[i]
		}
	}
	return nil
}

func TestIMAPConnector(t *testing.T) {
	var logs connectortest.LogBuffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	addr := startServer(t)
	a := newAdmin(t, addr)
	a.deliver(t, "Casey <casey@example.com>", "Lunch plans", "<a@x>", "")                            // uid 1
	a.deliver(t, "Old <old@example.com>", "Already read", "<b@x>", "", imap.FlagSeen)                // uid 2
	a.deliver(t, "News <news@list.example>", "Weekly digest", "<c@x>", "List-Id: <weekly.list>\r\n") // uid 3
	a.deliver(t, "Boss <boss@example.com>", "Re: Lunch plans", "<d@x>", "References: <a@x>\r\nIn-Reply-To: <a@x>\r\n")
	a.deliver(t, "Taylor <taylor@family.example.org>", "Family list", "<e@x>", "List-Id: <family.list>\r\n") // VIP domain beats List-Id
	a.deliver(t, "Slack <notification@slack.com>", "[Slack] Jordan mentioned you in #ops", "<f@x>", "")      // uid 6

	sink := connectortest.New(t, "imap", "imap:mbox")
	stop := run(t, sink, addr, "")
	connectortest.Eventually(t, "first sync", func() bool { return len(sink.Open(t)) == 3 && sink.OKs() > 0 })

	items := sink.Open(t)
	thread := bySummary(items, "Re: Lunch plans")
	if thread == nil || thread.Count != 2 || thread.Severity != model.Attention || thread.Kind != model.KindMail {
		t.Fatalf("thread item: %+v", items)
	}
	if fam := bySummary(items, "Family list"); fam == nil || fam.Severity != model.Attention {
		t.Fatalf("VIP list mail: %+v", items)
	}
	if sl := bySummary(items, "[Slack] Jordan mentioned you in #ops"); sl == nil || sl.Kind != model.KindMention {
		t.Fatalf("slack notification mail: %+v", items)
	}
	if bySummary(items, "Already read") != nil || bySummary(items, "Weekly digest") != nil {
		t.Fatal("seen or list mail raised an item")
	}
	if !strings.HasSuffix(sink.Cursor(), ":6") {
		t.Fatalf("cursor %q", sink.Cursor())
	}

	// IDLE picks up new mail.
	a.deliver(t, "Jordan <jordan@example.com>", "Quick question", "<g@x>", "") // uid 7
	connectortest.Eventually(t, "idle delivery", func() bool { return bySummary(sink.Open(t), "Quick question") != nil })

	// Reading the thread elsewhere resolves it; moving a message resolves its item.
	a.markSeen(t, 1, 4)
	a.move(t, 7)
	deadline := time.Now().Add(5 * time.Second)
	for {
		open := sink.Open(t)
		if bySummary(open, "Re: Lunch plans") == nil && bySummary(open, "Quick question") == nil {
			break
		}
		if time.Now().After(deadline) {
			for _, it := range open {
				t.Logf("still open: %q count=%d", it.Summary, it.Count)
			}
			t.Fatal("timed out waiting for reconcile")
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()

	// A restart resumes from the cursor without duplicates.
	before := len(sink.Open(t))
	stop = run(t, sink, addr, sink.Cursor())
	time.Sleep(300 * time.Millisecond)
	stop()
	if after := len(sink.Open(t)); after != before {
		t.Fatalf("restart changed open items %d -> %d", before, after)
	}

	for _, leak := range []string{"Lunch", "Casey", "BODY-SECRET-TEXT", "Quick question", pass} {
		if strings.Contains(logs.String(), leak) {
			t.Errorf("log contains %q", leak)
		}
	}
}

func TestUIDValidityChangeResolvesStaleItems(t *testing.T) {
	addr := startServer(t)
	a := newAdmin(t, addr)
	a.deliver(t, "Casey <casey@example.com>", "Hello", "<a@x>", "")
	sink := connectortest.New(t, "imap", "imap:mbox")
	// An item from before the mailbox was recreated (UIDVALIDITY 77).
	stale := "INBOX/77/5"
	if _, err := sink.Ingest(context.Background(), model.Observation{DeliveryID: stale, ObjectID: stale,
		Kind: model.KindMail, Summary: "Old mail", CorrelationKeys: []string{"imap:" + stale}}); err != nil {
		t.Fatal(err)
	}
	stop := run(t, sink, addr, "77:99")
	connectortest.Eventually(t, "resync and resolve", func() bool {
		open := sink.Open(t)
		return bySummary(open, "Hello") != nil && bySummary(open, "Old mail") == nil
	})
	stop()
}

func TestCredsValidation(t *testing.T) {
	for _, c := range []string{
		`{}`,
		`{"host":"imap.mailbox.org:993","username":"u"}`,
		`{"host":"imap.mailbox.org:993","username":"u","password":"p","insecure_plain":true}`,
	} {
		if _, err := New([]byte(c)); err == nil {
			t.Errorf("accepted %s", c)
		}
	}
	if _, err := New([]byte(`{"host":"imap.mailbox.org:993","username":"u","password":"p"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestCheck(t *testing.T) {
	addr := startServer(t)
	if err := Check(context.Background(), creds(addr)); err != nil {
		t.Fatalf("good creds: %v", err)
	}
	bad, _ := json.Marshal(map[string]any{"host": addr, "username": user, "password": "wrong", "insecure_plain": true})
	err := Check(context.Background(), bad)
	if err == nil || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("bad password: %v", err)
	}
	folder, _ := json.Marshal(map[string]any{"host": addr, "username": user, "password": pass, "insecure_plain": true, "folder": "Nope"})
	if err := Check(context.Background(), folder); err == nil {
		t.Fatal("missing folder accepted")
	}
}
