package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/ref"
)

func TestReferenceMigrationAppendsToExistingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range schema[:2] {
		if _, err := db.Exec(step); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`CREATE TABLE schema_version(v INTEGER NOT NULL); INSERT INTO schema_version VALUES(2); INSERT INTO accounts(id,source,label) VALUES('imap:kept','imap','kept')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	st, err := Open(path, testSealer(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Account(context.Background(), "imap:kept"); err != nil {
		t.Fatal(err)
	}
	if refs, err := st.OpenRefs(context.Background(), 100); err != nil || len(refs) != 0 {
		t.Fatalf("migration: %+v %v", refs, err)
	}
}

func TestPresenceMigrationFromPublishedStepThree(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "step3.db")
	key := testSealer(t)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range schema[:3] {
		if _, err := db.Exec(step); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`CREATE TABLE schema_version(v INTEGER NOT NULL); INSERT INTO schema_version VALUES(3)`); err != nil {
		t.Fatal(err)
	}
	old := &Store{db: db, seal: key}
	if err := old.SetCreds(ctx, "imap:kept", []byte(`{"password":"sealed-test-only"}`)); err != nil {
		t.Fatal(err)
	}
	if err := old.SetEnabled(ctx, "imap:kept", true); err != nil {
		t.Fatal(err)
	}
	item := mustApply(t, old, model.Observation{Source: "vps", AccountID: "vps:fixture", DeliveryID: "old", ObjectID: "old"}, raiseDM)
	r := ref.Ref{Scheme: "mail", Locator: "old@example.com"}
	k := old.refKey(r)
	enc, err := key.SealString(fmt.Sprintf("%s/%d/%s", fieldRef, item.ItemID, k), r.Locator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO item_refs(item_id,key,scheme,locator_enc,generation,raised_at) VALUES(?,?,?,?,?,?); INSERT INTO item_keys(key,item_id) VALUES(?,?)`, item.ItemID, k, r.Scheme, enc, "published-generation", t0.UnixNano(), k, item.ItemID); err != nil {
		t.Fatal(err)
	}
	var oldKey, generation string
	var raised int64
	var locator, creds []byte
	if err := db.QueryRow(`SELECT key,generation,raised_at,locator_enc FROM item_refs`).Scan(&oldKey, &generation, &raised, &locator); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT creds_enc FROM accounts WHERE id='imap:kept'`).Scan(&creds); err != nil {
		t.Fatal(err)
	}
	old.Close()
	st, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var seen sql.NullInt64
	var newKey, newGeneration string
	var newRaised int64
	var newLocator, newCreds []byte
	if err := st.db.QueryRow(`SELECT key,generation,raised_at,locator_enc,seen_open_at FROM item_refs WHERE item_id=?`, item.ItemID).Scan(&newKey, &newGeneration, &newRaised, &newLocator, &seen); err != nil {
		t.Fatal(err)
	}
	if seen.Valid || oldKey != newKey || generation != newGeneration || raised != newRaised || string(locator) != string(newLocator) {
		t.Fatal("migration changed attachment or invented presence")
	}
	if err := st.db.QueryRow(`SELECT creds_enc FROM accounts WHERE id='imap:kept'`).Scan(&newCreds); err != nil {
		t.Fatal(err)
	}
	if string(creds) != string(newCreds) {
		t.Fatal("migration changed credentials")
	}
	if got, err := st.Creds(ctx, "imap:kept"); err != nil || string(got) != `{"password":"sealed-test-only"}` {
		t.Fatalf("credentials: %s %v", got, err)
	}
	if a, err := st.Account(ctx, "imap:kept"); err != nil || !a.Enabled {
		t.Fatalf("account: %+v %v", a, err)
	}
	refs, err := st.OpenRefs(ctx, 10)
	if err != nil || len(refs) != 1 || refs[0].Ref != (ref.Ref{Scheme: "mail", Locator: "old@example.com"}) {
		t.Fatalf("refs: %+v %v", refs, err)
	}
	var version int
	if err := st.db.QueryRow(`SELECT max(v) FROM schema_version`).Scan(&version); err != nil || version != 4 {
		t.Fatalf("version: %d %v", version, err)
	}
}

func TestVerifyAllChecksResolvedReferenceCiphertext(t *testing.T) {
	for _, ciphertext := range []string{"x'00'", "x''"} {
		t.Run(ciphertext, func(t *testing.T) {
			st := openTest(t)
			ctx := context.Background()
			r := mustApply(t, st, model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: "ref", ObjectID: "ref", Refs: []string{"mail:private@example.com"}}, raiseDM)
			if err := st.Dismiss(ctx, r.ItemID, t0); err != nil {
				t.Fatal(err)
			}
			if _, err := st.VerifyAll(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := st.db.ExecContext(ctx, `UPDATE item_refs SET locator_enc=`+ciphertext); err != nil {
				t.Fatal(err)
			}
			if _, err := st.VerifyAll(ctx); err == nil {
				t.Fatal("verify accepted corrupt resolved reference ciphertext")
			}
		})
	}
}

func TestReferencePreparationDoesNotMutateCallerKeys(t *testing.T) {
	st := openTest(t)
	keys := []string{"native:object", "caller-owned"}
	mustApply(t, st, model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: "owned", ObjectID: "owned", CorrelationKeys: keys[:1], Refs: []string{"mail:private@example.com"}}, raiseDM)
	if keys[1] != "caller-owned" {
		t.Fatal("reference preparation overwrote the caller's slice backing array")
	}
}

func TestReferencePrivacyCorrelationAndCascade(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	o := model.Observation{Source: "imap", AccountID: "imap:mailbox", DeliveryID: "INBOX/1/2", ObjectID: "INBOX/1/2", OccurrenceKey: "thread/Unique@example.com", MailMessageID: "Unique@example.com"}
	r := mustApply(t, st, o, raiseDM)
	if refs, err := st.OpenRefs(ctx, 100); err != nil || len(refs) != 0 {
		t.Fatalf("implicit mail key enabled checks: %+v %v", refs, err)
	}
	o = model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: "alert", ObjectID: "alert", Refs: []string{"mail:<Unique@EXAMPLE.COM>"}}
	merged := mustApply(t, st, o, raiseDM)
	if merged.Created || merged.ItemID != r.ItemID {
		t.Fatalf("not correlated: %+v", merged)
	}
	refs, err := st.OpenRefs(ctx, 100)
	if err != nil || len(refs) != 1 || refs[0].Ref.String() != "mail:Unique@example.com" || !strings.HasPrefix(refs[0].Key, "ref:mail:") || strings.Contains(refs[0].Key, "Unique") {
		t.Fatalf("refs: %+v %v", refs, err)
	}
	for _, q := range []string{`SELECT occurrence_key FROM observations`, `SELECT correlation_keys FROM observations`, `SELECT key FROM item_keys`, `SELECT CAST(locator_enc AS TEXT) FROM item_refs`} {
		rows, err := st.db.QueryContext(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(v, "Unique") || strings.Contains(v, "example.com") {
				t.Fatalf("plaintext Message-ID in %s", q)
			}
		}
		rows.Close()
	}
	if err := st.Dismiss(ctx, r.ItemID, t0); err != nil {
		t.Fatal(err)
	}
	if err := st.Retain(ctx, t0.Add(91*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"item_refs", "item_keys"} {
		var n int
		if err := st.db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s retained: %d %v", table, n, err)
		}
	}
	// Purging the item's owning account cascades the sealed locator too.
	r = mustApply(t, st, model.Observation{Source: "vps", AccountID: "vps:purge", DeliveryID: "purge", ObjectID: "purge", Refs: []string{"donetick:12"}}, raiseDM)
	if _, err := st.PurgeAccount(ctx, "vps:purge", t0); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM item_refs WHERE item_id=?`, r.ItemID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("purge retained refs: %d %v", n, err)
	}
}

func TestReferenceResolutionAuditAndIdempotency(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	r := mustApply(t, st, model.Observation{Source: "vps", AccountID: "vps:default", DeliveryID: "raised", ObjectID: "raised", Refs: []string{"github:owner/repo/12"}}, raiseDM)
	targets, err := st.OpenRefs(ctx, 10)
	if err != nil || len(targets) != 1 {
		t.Fatalf("targets: %+v %v", targets, err)
	}
	o := model.Observation{Source: "attn", AccountID: "attn:refs", DeliveryID: "check/opaque/1", ObjectID: "opaque", SourceState: model.StateDone, Refs: []string{"github:owner/repo/12"}, RefSnapshot: targets[0].Snapshot}
	resolved := mustApply(t, st, o, model.Decision{Action: model.Resolve})
	if len(resolved.Resolved) != 1 || resolved.Resolved[0] != r.ItemID {
		t.Fatal(resolved)
	}
	if duplicate := mustApply(t, st, o, model.Decision{Action: model.Resolve}); !duplicate.Duplicate {
		t.Fatal("check retry not idempotent")
	}
	var n int
	if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM item_events WHERE item_id=? AND actor='upstream' AND event='resolved' AND detail='github'`, r.ItemID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit: %d %v", n, err)
	}
}

func TestManualReferenceResolveAllCurrentAttachmentsAcrossAccounts(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	first := mustApply(t, st, model.Observation{Source: "vps", AccountID: "vps:first", DeliveryID: "first", ObjectID: "first", Refs: []string{"donetick:12"}}, raiseDM)
	second := mustApply(t, st, model.Observation{Source: "webhook", AccountID: "webhook:second", DeliveryID: "old", ObjectID: "old"}, raiseDM)
	attached := mustApply(t, st, model.Observation{Source: "webhook", AccountID: "webhook:second", DeliveryID: "new-ref", ObjectID: "old", Refs: []string{"donetick:12"}}, raiseDM)
	if attached.ItemID != second.ItemID || first.ItemID == second.ItemID {
		t.Fatalf("fixture attachments: first=%+v second=%+v attached=%+v", first, second, attached)
	}
	targets, err := st.OpenRefs(ctx, 10)
	if err != nil || len(targets) != 1 || len(targets[0].Snapshot) != 2 {
		t.Fatalf("snapshot must include both attachments: %+v %v", targets, err)
	}
	res := mustApply(t, st, model.Observation{Source: "vps", AccountID: "vps:manual", DeliveryID: "resolve", SourceState: model.StateDone, Refs: []string{"donetick:12"}}, model.Decision{Action: model.Resolve})
	if len(res.Resolved) != 2 {
		t.Fatalf("manual ref resolve did not cover all accounts: %+v", res)
	}
	for _, id := range []int64{first.ItemID, second.ItemID} {
		it, err := st.Item(ctx, id)
		if err != nil || it.State != model.ItemResolved {
			t.Fatalf("manual resolve item %d: %+v %v", id, it, err)
		}
	}
}

func TestCheckerWithoutSnapshotCannotResolve(t *testing.T) {
	st := openTest(t)
	r := mustApply(t, st, model.Observation{Source: "vps", AccountID: "vps:fixture", DeliveryID: "alert", Refs: []string{"github:owner/repo/12"}}, raiseDM)
	res := mustApply(t, st, model.Observation{Source: "attn", AccountID: "attn:refs", DeliveryID: "check/missing", SourceState: model.StateDone, Refs: []string{"github:owner/repo/12"}}, model.Decision{Action: model.Resolve})
	it, err := st.Item(context.Background(), r.ItemID)
	if err != nil || it.State != model.ItemOpen || len(res.Resolved) != 0 {
		t.Fatalf("checker without snapshot: %+v %+v %v", res, it, err)
	}
}
