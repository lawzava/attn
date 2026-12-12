package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/model"
)

// Token scopes.
const (
	ScopeHousehold = "household:read" // the kitchen screen's feed, nothing else
	ScopeSession   = "owner:session"  // a passkey-backed owner session
	ScopeEnroll    = "owner:enroll"   // one-time passkey enrollment code
	ScopeBusy      = "busy:read"      // a public free/busy link; the token is in the URL
)

// Token is a stored credential; the plaintext is never kept.
type Token struct {
	ID        int64
	Principal string
	Scope     string
	ExpiresAt time.Time
	// Accounts limits a free/busy link to these calendars; empty means all.
	Accounts []string
}

func hashToken(plain string) []byte {
	h := sha256.Sum256([]byte(plain))
	return h[:]
}

// CreateToken returns a new random token. ttl 0 means no expiry.
func (s *Store) CreateToken(ctx context.Context, principal, scope string, ttl time.Duration, now time.Time) (string, error) {
	return s.createToken(ctx, principal, scope, "", ttl, now)
}

// CreateBusyLink returns a new free/busy token covering the given calendar
// accounts, or every calendar when accounts is empty.
func (s *Store) CreateBusyLink(ctx context.Context, principal string, accounts []string, ttl time.Duration, now time.Time) (string, error) {
	for _, id := range accounts {
		if _, _, err := SplitAccountID(id); err != nil {
			return "", err
		}
	}
	return s.createToken(ctx, principal, ScopeBusy, strings.Join(accounts, ","), ttl, now)
}

func (s *Store) createToken(ctx context.Context, principal, scope, accounts string, ttl time.Duration, now time.Time) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	plain := "attn_" + base64.RawURLEncoding.EncodeToString(b)
	var exp any
	if ttl > 0 {
		exp = now.Add(ttl).Unix()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO tokens (principal, scope, sha256, created_at, expires_at, accounts) VALUES (?,?,?,?,?,?)`,
		principal, scope, hashToken(plain), now.Unix(), exp, accounts)
	return plain, err
}

// splitAccounts reads the accounts column; account ids never hold a comma.
func splitAccounts(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// LookupToken returns the live token matching plain.
func (s *Store) LookupToken(ctx context.Context, plain string, now time.Time) (Token, error) {
	var t Token
	var accounts string
	err := s.db.QueryRowContext(ctx, `SELECT id, principal, scope, accounts FROM tokens
		WHERE sha256 = ? AND revoked = 0 AND (expires_at IS NULL OR expires_at > ?)`, hashToken(plain), now.Unix()).
		Scan(&t.ID, &t.Principal, &t.Scope, &accounts)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	t.Accounts = splitAccounts(accounts)
	return t, err
}

// ConsumeToken validates a one-time token of the given scope and revokes it.
func (s *Store) ConsumeToken(ctx context.Context, plain, scope string, now time.Time) (Token, error) {
	var t Token
	err := s.db.QueryRowContext(ctx, `UPDATE tokens SET revoked = 1
		WHERE sha256 = ? AND scope = ? AND revoked = 0 AND (expires_at IS NULL OR expires_at > ?)
		RETURNING id, principal, scope`, hashToken(plain), scope, now.Unix()).Scan(&t.ID, &t.Principal, &t.Scope)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

// RevokeToken revokes a token by id.
func (s *Store) RevokeToken(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE tokens SET revoked = 1 WHERE id = ?`, id)
	return err
}

// RevokeScope revokes every token of a scope, e.g. all owner sessions.
func (s *Store) RevokeScope(ctx context.Context, scope string) (int64, error) {
	r, err := s.db.ExecContext(ctx, `UPDATE tokens SET revoked = 1 WHERE scope = ? AND revoked = 0`, scope)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// ListTokens lists live tokens without their hashes.
func (s *Store) ListTokens(ctx context.Context, now time.Time) ([]Token, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, principal, scope FROM tokens
		WHERE revoked = 0 AND (expires_at IS NULL OR expires_at > ?) AND scope != ? ORDER BY id`, now.Unix(), ScopeSession)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		if err := rows.Scan(&t.ID, &t.Principal, &t.Scope); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Account is one connector account. Credentials are only reachable via Creds.
type Account struct {
	ID        string
	Source    string
	Label     string
	HasCreds  bool
	Cursor    string
	LastOK    time.Time
	LastError string
	Enabled   bool
}

var accountID = regexp.MustCompile(`^([a-z]+):([A-Za-z0-9._-]{1,64})$`)

// SplitAccountID splits "source:label" and validates both parts.
func SplitAccountID(id string) (source, label string, err error) {
	m := accountID.FindStringSubmatch(id)
	if m == nil {
		return "", "", fmt.Errorf("account id %q: want source:label, e.g. imap:mailbox", id)
	}
	return m[1], m[2], nil
}

// SetCreds creates the account if needed and replaces its sealed credentials.
// A new account starts disabled.
func (s *Store) SetCreds(ctx context.Context, id string, creds []byte) error {
	source, label, err := SplitAccountID(id)
	if err != nil {
		return err
	}
	var enc []byte
	if len(creds) > 0 {
		if enc, err = s.seal.Seal(fieldCreds, creds); err != nil {
			return err
		}
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO accounts (id, source, label, creds_enc) VALUES (?,?,?,?)
		ON CONFLICT (id) DO UPDATE SET creds_enc = excluded.creds_enc, last_error = ''`, id, source, label, enc)
	return err
}

// Creds returns an account's decrypted credentials.
func (s *Store) Creds(ctx context.Context, id string) ([]byte, error) {
	var enc []byte
	err := s.db.QueryRowContext(ctx, `SELECT creds_enc FROM accounts WHERE id = ?`, id).Scan(&enc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil || len(enc) == 0 {
		return nil, err
	}
	return s.seal.Open(fieldCreds, enc)
}

const accountColumns = `id, source, label, creds_enc IS NOT NULL, cursor, last_ok, last_error, enabled`

func scanAccount(r scanner) (Account, error) {
	var a Account
	var lastOK sql.NullInt64
	err := r.Scan(&a.ID, &a.Source, &a.Label, &a.HasCreds, &a.Cursor, &lastOK, &a.LastError, &a.Enabled)
	a.LastOK = fromUnix(lastOK)
	return a, err
}

// Account returns one account.
func (s *Store) Account(ctx context.Context, id string) (Account, error) {
	a, err := scanAccount(s.db.QueryRowContext(ctx, `SELECT `+accountColumns+` FROM accounts WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// Accounts lists every account.
func (s *Store) Accounts(ctx context.Context) ([]Account, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+accountColumns+` FROM accounts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) updateAccount(ctx context.Context, id, set string, args ...any) error {
	r, err := s.db.ExecContext(ctx, `UPDATE accounts SET `+set+` WHERE id = ?`, append(args, id)...)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetEnabled turns an account's connector on or off.
func (s *Store) SetEnabled(ctx context.Context, id string, on bool) error {
	return s.updateAccount(ctx, id, `enabled = ?`, on)
}

// SaveCursor persists a connector's resume position.
func (s *Store) SaveCursor(ctx context.Context, id, cursor string) error {
	return s.updateAccount(ctx, id, `cursor = ?`, cursor)
}

// MarkOK records a successful sync.
func (s *Store) MarkOK(ctx context.Context, id string, now time.Time) error {
	return s.updateAccount(ctx, id, `last_ok = ?, last_error = ''`, now.Unix())
}

// MarkError records a connector failure. Callers pass errors without content.
func (s *Store) MarkError(ctx context.Context, id, msg string, now time.Time) error {
	return s.updateAccount(ctx, id, `last_error = ?`, model.Truncate(msg, 300))
}

// HouseholdItems returns household-visible items. It reads no observation
// column, so no private text can reach the household feed through it.
func (s *Store) HouseholdItems(ctx context.Context, limit int, now time.Time) ([]model.HouseholdItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, severity, household_text, created_at FROM items i
		WHERE visibility = 'household' AND household_text IS NOT NULL
		AND `+notExpired+` AND (state='acked' OR `+openAt+`)
		ORDER BY `+severityOrder+`, updated_at DESC LIMIT :max`, sql.Named("at", now.Unix()), sql.Named("max", limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.HouseholdItem
	for rows.Next() {
		var h model.HouseholdItem
		var since int64
		if err := rows.Scan(&h.ID, &h.Kind, &h.Severity, &h.Text, &since); err != nil {
			return nil, err
		}
		h.Since = time.Unix(since, 0)
		out = append(out, h)
	}
	return out, rows.Err()
}

// OwnerCounts counts open urgent and attention items.
func (s *Store) OwnerCounts(ctx context.Context, now time.Time) (urgent, attention int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE severity = 'urgent'), count(*) FILTER (WHERE severity = 'attention')
		FROM items i WHERE `+notExpired+` AND `+openAt, sql.Named("at", now.Unix())).Scan(&urgent, &attention)
	return
}

// Retention windows.
const (
	ContentRetention = 30 * 24 * time.Hour // after resolve
	DedupRetention   = 90 * 24 * time.Hour
)

// Retain purges content 30 days after resolve and dedup keys after 90 days.
func (s *Store) Retain(ctx context.Context, now time.Time) error {
	contentCut := now.Add(-ContentRetention).Unix()
	dedupCut := now.Add(-DedupRetention).Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	steps := []struct {
		q    string
		args []any
	}{
		// Content of observations no live or recently resolved item still shows.
		{`UPDATE observations SET actor_enc = NULL, summary_enc = NULL, link_enc = NULL
			WHERE (actor_enc IS NOT NULL OR summary_enc IS NOT NULL OR link_enc IS NOT NULL) AND received_at < ?
			AND id NOT IN (SELECT j.value FROM items i, json_each(i.observation_ids) j
			               WHERE i.state != 'resolved' OR i.resolved_at >= ?)
			AND id NOT IN (SELECT last_observation_id FROM items
			               WHERE last_observation_id IS NOT NULL AND (state != 'resolved' OR resolved_at >= ?))`,
			[]any{contentCut, contentCut, contentCut}},
		{`UPDATE items SET visibility = 'private', household_text = NULL
			WHERE state = 'resolved' AND resolved_at < ? AND household_text IS NOT NULL`, []any{contentCut}},
		{`DELETE FROM items WHERE state = 'resolved' AND resolved_at < ?`, []any{dedupCut}},
		{`DELETE FROM observations WHERE received_at < ?
			AND id NOT IN (SELECT j.value FROM items i, json_each(i.observation_ids) j)
			AND id NOT IN (SELECT last_observation_id FROM items WHERE last_observation_id IS NOT NULL)`, []any{dedupCut}},
	}
	for _, st := range steps {
		if _, err := tx.ExecContext(ctx, st.q, st.args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PurgeCounts reports what PurgeAccount removed.
type PurgeCounts struct {
	Observations int64
	Items        int64
}

// PurgeAccount deletes an account, its credentials, its observations, and
// every item that rests only on them.
func (s *Store) PurgeAccount(ctx context.Context, id string, now time.Time) (PurgeCounts, error) {
	var c PurgeCounts
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return c, err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, `DELETE FROM items WHERE account_id = ?`, id)
	if err != nil {
		return c, err
	}
	c.Items, _ = r.RowsAffected()
	// Items merged from another account keep only their other observations.
	if _, err := tx.ExecContext(ctx, `UPDATE items SET
		observation_ids = (SELECT json_group_array(j.value) FROM json_each(items.observation_ids) j
		                   WHERE j.value NOT IN (SELECT id FROM observations WHERE account_id = ?)),
		last_observation_id = CASE WHEN last_observation_id IN (SELECT id FROM observations WHERE account_id = ?)
		                      THEN NULL ELSE last_observation_id END
		WHERE EXISTS (SELECT 1 FROM json_each(items.observation_ids) j
		              WHERE j.value IN (SELECT id FROM observations WHERE account_id = ?))`, id, id, id); err != nil {
		return c, err
	}
	r, err = tx.ExecContext(ctx, `DELETE FROM observations WHERE account_id = ?`, id)
	if err != nil {
		return c, err
	}
	c.Observations, _ = r.RowsAffected()
	if _, err := tx.ExecContext(ctx, `DELETE FROM accounts WHERE id = ?`, id); err != nil {
		return c, err
	}
	if err := logEvent(ctx, tx, 0, now, "owner", "account_purged", id); err != nil {
		return c, err
	}
	return c, tx.Commit()
}

// Backup writes a consistent copy of the database to dst with VACUUM INTO,
// replacing any previous copy only once the new one is complete.
func (s *Store) Backup(ctx context.Context, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	_ = os.Remove(tmp)
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("vacuum into: %w", err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// EnsureHeartbeat starts tracking a heartbeat, using now as the baseline the
// first time so a fresh install does not report every heartbeat missed.
func (s *Store) EnsureHeartbeat(ctx context.Context, name string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO heartbeats (name, last_seen) VALUES (?,?)`, name, now.Unix())
	return err
}

// TouchHeartbeat records a heartbeat.
func (s *Store) TouchHeartbeat(ctx context.Context, name string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO heartbeats (name, last_seen) VALUES (?,?)
		ON CONFLICT (name) DO UPDATE SET last_seen = max(last_seen, excluded.last_seen)`, name, at.Unix())
	return err
}

// Heartbeats returns the last time each heartbeat was seen.
func (s *Store) Heartbeats(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, last_seen FROM heartbeats`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var name string
		var at int64
		if err := rows.Scan(&name, &at); err != nil {
			return nil, err
		}
		out[name] = time.Unix(at, 0)
	}
	return out, rows.Err()
}

// SavePasskey stores a WebAuthn credential (sealed JSON) by its id.
func (s *Store) SavePasskey(ctx context.Context, id, data []byte, now time.Time) error {
	enc, err := s.seal.Seal(fieldPasskey, data)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO passkeys (id, data_enc, created_at) VALUES (?,?,?)
		ON CONFLICT (id) DO UPDATE SET data_enc = excluded.data_enc`, id, enc, now.Unix())
	return err
}

// Passkeys returns every stored credential's JSON.
func (s *Store) Passkeys(ctx context.Context) ([][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT data_enc FROM passkeys ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var enc []byte
		if err := rows.Scan(&enc); err != nil {
			return nil, err
		}
		pt, err := s.seal.Open(fieldPasskey, enc)
		if err != nil {
			return nil, err
		}
		out = append(out, pt)
	}
	return out, rows.Err()
}

// DeletePasskeys removes every passkey; used before a fresh enrollment.
func (s *Store) DeletePasskeys(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM passkeys`)
	return err
}

// Ping checks the database answers.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
}

// VerifyCounts reports what VerifyAll decrypted.
type VerifyCounts struct {
	Items, Accounts, Passkeys, Observations int
}

// VerifyAll decrypts every sealed field. It proves a backup restores with
// the configured key.
func (s *Store) VerifyAll(ctx context.Context) (VerifyCounts, error) {
	var c VerifyCounts
	if err := s.verifyRefs(ctx); err != nil {
		return c, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM items`).Scan(&c.Items); err != nil {
		return c, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT actor_enc, summary_enc, link_enc FROM observations`)
	if err != nil {
		return c, err
	}
	for rows.Next() {
		var a, sm, ln []byte
		if err := rows.Scan(&a, &sm, &ln); err != nil {
			rows.Close()
			return c, err
		}
		if _, err := s.seal.OpenString(fieldActor, a); err != nil {
			rows.Close()
			return c, err
		}
		if _, err := s.seal.OpenString(fieldSummary, sm); err != nil {
			rows.Close()
			return c, err
		}
		if _, err := s.seal.OpenString(fieldLink, ln); err != nil {
			rows.Close()
			return c, err
		}
		c.Observations++
	}
	rows.Close()
	accounts, err := s.Accounts(ctx)
	if err != nil {
		return c, err
	}
	for _, a := range accounts {
		if _, err := s.Creds(ctx, a.ID); err != nil {
			return c, err
		}
		c.Accounts++
	}
	pk, err := s.Passkeys(ctx)
	if err != nil {
		return c, err
	}
	c.Passkeys = len(pk)
	return c, nil
}

// TokensInScope lists live tokens of one scope, newest first.
func (s *Store) TokensInScope(ctx context.Context, scope string, now time.Time) ([]Token, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, principal, scope, expires_at, accounts FROM tokens
		WHERE scope = ? AND revoked = 0 AND (expires_at IS NULL OR expires_at > ?) ORDER BY id DESC`, scope, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		var exp sql.NullInt64
		var accounts string
		if err := rows.Scan(&t.ID, &t.Principal, &t.Scope, &exp, &accounts); err != nil {
			return nil, err
		}
		t.ExpiresAt, t.Accounts = fromUnix(exp), splitAccounts(accounts)
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeInScope revokes a token only if it has the given scope, so a form
// for one kind of token cannot revoke another.
func (s *Store) RevokeInScope(ctx context.Context, id int64, scope string) error {
	r, err := s.db.ExecContext(ctx, `UPDATE tokens SET revoked = 1 WHERE id = ? AND scope = ? AND revoked = 0`, id, scope)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ReplaceCreds swaps an account's credentials only if they still equal
// expected, in one transaction, so a form based on stale credentials cannot
// overwrite newer ones (another tab, an OAuth callback).
func (s *Store) ReplaceCreds(ctx context.Context, id string, expected, creds []byte) error {
	enc, err := s.seal.Seal(fieldCreds, creds)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var cur []byte
	if err := tx.QueryRowContext(ctx, `SELECT creds_enc FROM accounts WHERE id = ?`, id).Scan(&cur); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	var plain []byte
	if len(cur) > 0 {
		if plain, err = s.seal.Open(fieldCreds, cur); err != nil {
			return err
		}
	}
	if !bytes.Equal(plain, expected) {
		return ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `UPDATE accounts SET creds_enc = ?, last_error = '' WHERE id = ?`, enc, id); err != nil {
		return err
	}
	return tx.Commit()
}
