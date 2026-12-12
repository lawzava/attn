package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bytes"
	"encoding/base64"

	"github.com/lawzava/attn/internal/seal"
)

func TestTokens(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	plain, err := st.CreateToken(ctx, "household-display", ScopeHousehold, 0, t0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "attn_") || len(plain) < 40 {
		t.Fatalf("token shape %q", plain[:5])
	}
	var raw []byte
	st.db.QueryRow(`SELECT sha256 FROM tokens`).Scan(&raw)
	if strings.Contains(string(raw), plain) || len(raw) != 32 {
		t.Fatal("token not stored as a sha256")
	}
	tok, err := st.LookupToken(ctx, plain, t0)
	if err != nil || tok.Scope != ScopeHousehold || tok.Principal != "household-display" {
		t.Fatalf("lookup: %+v %v", tok, err)
	}
	if _, err := st.LookupToken(ctx, plain+"x", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong token: %v", err)
	}
	if err := st.RevokeToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LookupToken(ctx, plain, t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked token still valid: %v", err)
	}
	short, _ := st.CreateToken(ctx, "owner", ScopeSession, time.Minute, t0)
	if _, err := st.LookupToken(ctx, short, t0.Add(2*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired token still valid: %v", err)
	}
	// One-time codes work exactly once.
	code, _ := st.CreateToken(ctx, "owner", ScopeEnroll, 15*time.Minute, t0)
	if _, err := st.ConsumeToken(ctx, code, ScopeEnroll, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeToken(ctx, code, ScopeEnroll, t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("code reused: %v", err)
	}
	if _, err := st.ConsumeToken(ctx, short, ScopeEnroll, t0); !errors.Is(err, ErrNotFound) {
		t.Fatal("a session token was consumed as an enroll code")
	}
}

func TestAccountsCredsAreSealedAndDisabledByDefault(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	if err := st.SetCreds(ctx, "imap:mbox", []byte(`{"password":"hunter2"}`)); err != nil {
		t.Fatal(err)
	}
	a, err := st.Account(ctx, "imap:mbox")
	if err != nil {
		t.Fatal(err)
	}
	if a.Enabled || a.Source != "imap" || a.Label != "mbox" {
		t.Fatalf("account: %+v", a)
	}
	var raw []byte
	st.db.QueryRow(`SELECT creds_enc FROM accounts`).Scan(&raw)
	if strings.Contains(string(raw), "hunter2") {
		t.Fatal("creds stored in clear")
	}
	c, err := st.Creds(ctx, "imap:mbox")
	if err != nil || string(c) != `{"password":"hunter2"}` {
		t.Fatalf("creds: %q %v", c, err)
	}
	if err := st.SetEnabled(ctx, "imap:mbox", true); err != nil {
		t.Fatal(err)
	}
	_ = st.SaveCursor(ctx, "imap:mbox", "uv=1;uid=9")
	_ = st.MarkError(ctx, "imap:mbox", "dial: timeout", t0)
	a, _ = st.Account(ctx, "imap:mbox")
	if !a.Enabled || a.Cursor != "uv=1;uid=9" || a.LastError != "dial: timeout" {
		t.Fatalf("account after updates: %+v", a)
	}
	_ = st.MarkOK(ctx, "imap:mbox", t0)
	a, _ = st.Account(ctx, "imap:mbox")
	if a.LastError != "" || !a.LastOK.Equal(t0) {
		t.Fatalf("after ok: %+v", a)
	}
	if err := st.SetCreds(ctx, "nocolon", nil); err == nil {
		t.Fatal("account id without source accepted")
	}
}

func TestHouseholdProjectionIsDefaultDeny(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	priv := mustApply(t, st, slackMsg("1.1", "1.1", "PRIVATE-SUMMARY"), raiseDM)
	shared := mustApply(t, st, slackMsg("2.1", "2.1", "PRIVATE-TOO"), raiseDM)
	if err := st.Share(ctx, shared.ItemID, "Alex is on a call until 11", t0); err != nil {
		t.Fatal(err)
	}
	items, err := st.HouseholdItems(ctx, 5, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != shared.ItemID || items[0].Text != "Alex is on a call until 11" {
		t.Fatalf("household items: %+v", items)
	}
	_ = priv
	urgent, attention, err := st.OwnerCounts(ctx, t0)
	if err != nil || urgent != 0 || attention != 2 {
		t.Fatalf("counts %d %d %v", urgent, attention, err)
	}
	// Truncated server side: the kitchen screen hides overflow on the client.
	for i := 0; i < 8; i++ {
		r := mustApply(t, st, slackMsg("3."+string(rune('a'+i)), "3."+string(rune('a'+i)), "x"), raiseDM)
		_ = st.Share(ctx, r.ItemID, "shared", t0)
	}
	items, _ = st.HouseholdItems(ctx, 5, t0)
	if len(items) != 5 {
		t.Fatalf("want 5 household items, got %d", len(items))
	}
	if err := st.Share(ctx, priv.ItemID, strings.Repeat("x", MaxHouseholdText+1), t0); err == nil {
		t.Fatal("over-long household text accepted")
	}
	if err := st.Share(ctx, priv.ItemID, "   ", t0); err == nil {
		t.Fatal("blank household text accepted")
	}
}

func TestRetention(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	r := mustApply(t, st, slackMsg("1.1", "1.1", "old content"), raiseDM)
	_ = st.Dismiss(ctx, r.ItemID, t0)
	live := mustApply(t, st, slackMsg("2.1", "2.1", "live content"), raiseDM)

	// Day 29: nothing purged.
	if err := st.Retain(ctx, t0.Add(29*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if it, _ := st.Item(ctx, r.ItemID); it.Summary != "old content" {
		t.Fatalf("purged too early: %q", it.Summary)
	}
	// Day 31: content gone, dedup row kept.
	_ = st.Retain(ctx, t0.Add(31*24*time.Hour))
	if it, _ := st.Item(ctx, r.ItemID); it.Summary != "" || it.Actor != "" || it.Link != "" {
		t.Fatalf("content survived 30 days after resolve: %+v", it)
	}
	if it, _ := st.Item(ctx, live.ItemID); it.Summary != "live content" {
		t.Fatal("open item content purged")
	}
	if res := mustApply(t, st, slackMsg("1.1", "1.1", "old content"), raiseDM); !res.Duplicate {
		t.Fatal("dedup key lost before 90 days")
	}
	// Day 91: dedup keys and the resolved item are gone.
	_ = st.Retain(ctx, t0.Add(91*24*time.Hour))
	if _, err := st.Item(ctx, r.ItemID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resolved item kept past 90 days: %v", err)
	}
	var n int
	st.db.QueryRow(`SELECT count(*) FROM observations WHERE delivery_id = '1.1'`).Scan(&n)
	if n != 0 {
		t.Fatal("dedup key kept past 90 days")
	}
	st.db.QueryRow(`SELECT count(*) FROM observations WHERE delivery_id = '2.1'`).Scan(&n)
	if n != 1 {
		t.Fatal("observation behind an open item deleted")
	}
}

func TestPurgeAccount(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	_ = st.SetCreds(ctx, "slack:acme", []byte(`{}`))
	r := mustApply(t, st, slackMsg("1.1", "1.1", "acme content"), raiseDM)
	other := slackMsg("9.1", "9.1", "other content")
	other.AccountID = "slack:other"
	keep := mustApply(t, st, other, raiseDM)

	n, err := st.PurgeAccount(ctx, "slack:acme", t0)
	if err != nil || n.Observations != 1 || n.Items != 1 {
		t.Fatalf("purge: %+v %v", n, err)
	}
	if _, err := st.Item(ctx, r.ItemID); !errors.Is(err, ErrNotFound) {
		t.Fatal("item survived purge")
	}
	if _, err := st.Account(ctx, "slack:acme"); !errors.Is(err, ErrNotFound) {
		t.Fatal("account survived purge")
	}
	if it, _ := st.Item(ctx, keep.ItemID); it.Summary != "other content" {
		t.Fatal("purge touched another account")
	}
}

func TestBackupRestore(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	r := mustApply(t, st, slackMsg("1.1", "1.1", "backed up"), raiseDM)
	_ = st.SetCreds(ctx, "imap:mbox", []byte(`{"password":"p"}`))
	dir := t.TempDir()
	dst := filepath.Join(dir, "backup", "attn.db")
	if err := st.Backup(ctx, dst); err != nil {
		t.Fatal(err)
	}
	// A second run replaces the first instead of failing on the existing file.
	mustApply(t, st, slackMsg("2.1", "2.1", "later"), raiseDM)
	if err := st.Backup(ctx, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temporary backup file left behind")
	}

	restored, err := Open(dst, testSealer(t))
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	it, err := restored.Item(ctx, r.ItemID)
	if err != nil || it.Summary != "backed up" {
		t.Fatalf("restored item: %+v %v", it, err)
	}
	if c, err := restored.Creds(ctx, "imap:mbox"); err != nil || string(c) != `{"password":"p"}` {
		t.Fatalf("restored creds: %v", err)
	}
	// Without the key the backup's content is unreadable.
	db, _ := sql.Open("sqlite", dst)
	defer db.Close()
	var raw []byte
	db.QueryRow(`SELECT summary_enc FROM observations LIMIT 1`).Scan(&raw)
	if strings.Contains(string(raw), "backed up") {
		t.Fatal("backup holds plaintext")
	}
}

func TestHeartbeats(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	if err := st.EnsureHeartbeat(ctx, "vps-backup", t0); err != nil {
		t.Fatal(err)
	}
	_ = st.EnsureHeartbeat(ctx, "vps-backup", t0.Add(time.Hour)) // keeps the first baseline
	hb, _ := st.Heartbeats(ctx)
	if !hb["vps-backup"].Equal(t0) {
		t.Fatalf("baseline %v", hb["vps-backup"])
	}
	_ = st.TouchHeartbeat(ctx, "vps-backup", t0.Add(2*time.Hour))
	hb, _ = st.Heartbeats(ctx)
	if !hb["vps-backup"].Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("after touch %v", hb["vps-backup"])
	}
}

func TestVerifyAllFailsWithTheWrongKey(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	mustApply(t, st, slackMsg("1.1", "1.1", "x"), raiseDM)
	_ = st.SetCreds(ctx, "imap:mbox", []byte(`{}`))
	dst := filepath.Join(t.TempDir(), "b.db")
	if err := st.Backup(ctx, dst); err != nil {
		t.Fatal(err)
	}
	good, _ := Open(dst, testSealer(t))
	n, err := good.VerifyAll(ctx)
	good.Close()
	if err != nil || n.Items != 1 || n.Accounts != 1 || n.Observations != 1 {
		t.Fatalf("verify: %+v %v", n, err)
	}
	other, _ := seal.New(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	bad, _ := Open(dst, other)
	defer bad.Close()
	if _, err := bad.VerifyAll(ctx); err == nil {
		t.Fatal("backup verified with the wrong key")
	}
}

func TestScopedTokenListAndRevoke(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	_, _ = st.CreateToken(ctx, "friend", ScopeBusy, 0, t0)
	hh, _ := st.CreateToken(ctx, "household-display", ScopeHousehold, 0, t0)
	list, err := st.TokensInScope(ctx, ScopeBusy, t0)
	if err != nil || len(list) != 1 || list[0].Principal != "friend" {
		t.Fatalf("busy tokens: %+v %v", list, err)
	}
	hhTok, _ := st.LookupToken(ctx, hh, t0)
	if err := st.RevokeInScope(ctx, hhTok.ID, ScopeBusy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoking a household token as busy: %v", err)
	}
	if _, err := st.LookupToken(ctx, hh, t0); err != nil {
		t.Fatal("household token was revoked through the busy scope")
	}
	if err := st.RevokeInScope(ctx, list[0].ID, ScopeBusy); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.TokensInScope(ctx, ScopeBusy, t0); len(list) != 0 {
		t.Fatal("busy token not revoked")
	}
}

func TestReplaceCredsIsCompareAndSwap(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	_ = st.SetCreds(ctx, "gcal:work", []byte(`{"a":1}`))
	if err := st.ReplaceCreds(ctx, "gcal:work", []byte(`{"a":1}`), []byte(`{"a":2}`)); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceCreds(ctx, "gcal:work", []byte(`{"a":1}`), []byte(`{"a":3}`)); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale replace: %v", err)
	}
	if c, _ := st.Creds(ctx, "gcal:work"); string(c) != `{"a":2}` {
		t.Fatalf("creds %s", c)
	}
}

// A free/busy link can cover chosen calendars only; no choice means all.
func TestBusyLinkCalendars(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	mirror, err := st.CreateBusyLink(ctx, "work mirror", []string{"caldav:personal", "ics:family"}, 0, t0)
	if err != nil {
		t.Fatal(err)
	}
	all, _ := st.CreateBusyLink(ctx, "Casey", nil, 0, t0)
	tok, err := st.LookupToken(ctx, mirror, t0)
	if err != nil || tok.Scope != ScopeBusy || strings.Join(tok.Accounts, " ") != "caldav:personal ics:family" {
		t.Fatalf("mirror link: %+v %v", tok, err)
	}
	if tok, _ := st.LookupToken(ctx, all, t0); len(tok.Accounts) != 0 {
		t.Fatalf("an all-calendars link lists %v", tok.Accounts)
	}
	list, _ := st.TokensInScope(ctx, ScopeBusy, t0)
	if len(list) != 2 || list[1].Principal != "work mirror" || len(list[1].Accounts) != 2 || len(list[0].Accounts) != 0 {
		t.Fatalf("links %+v", list)
	}
	for _, bad := range [][]string{{"caldav:a,ics:b"}, {""}, {"nosource"}} {
		if _, err := st.CreateBusyLink(ctx, "x", bad, 0, t0); err == nil {
			t.Errorf("link accepted calendar %q", bad)
		}
	}
}

// A database made before links named their calendars upgrades in place, and
// its links keep covering every calendar.
func TestMigrationKeepsEarlierTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "attn.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`CREATE TABLE schema_version (v INTEGER NOT NULL)`, schema[0], `INSERT INTO schema_version (v) VALUES (1)`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO tokens (principal, scope, sha256, created_at) VALUES ('Casey', ?, ?, ?)`,
		ScopeBusy, hashToken("attn_earlier"), t0.Unix()); err != nil {
		t.Fatal(err)
	}
	db.Close()
	st, err := Open(path, testSealer(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tok, err := st.LookupToken(context.Background(), "attn_earlier", t0)
	if err != nil || tok.Principal != "Casey" || len(tok.Accounts) != 0 {
		t.Fatalf("earlier link after upgrade: %+v %v", tok, err)
	}
}
