// Package store keeps attn's state in one SQLite file.
//
// Every write that ingests an observation runs in one IMMEDIATE transaction:
// the dedup row, the item change and the audit event commit together, and a
// caller acknowledges its source only after Apply returns nil.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/seal"

	_ "modernc.org/sqlite"
)

// Field names bind each ciphertext to its column.
const (
	fieldActor   = "observations.actor"
	fieldSummary = "observations.summary"
	fieldLink    = "observations.link"
	fieldCreds   = "accounts.creds"
	fieldPasskey = "passkeys.data"
)

// ErrNotFound is returned for an unknown item, account or token.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a compare-and-swap finds newer data.
var ErrConflict = errors.New("changed meanwhile")

// Store is the database handle.
type Store struct {
	db   *sql.DB
	seal *seal.Sealer
}

// Open opens or creates the database at path and applies the schema.
func Open(path string, s *seal.Sealer) (*Store, error) {
	q := url.Values{}
	for _, p := range []string{"busy_timeout(10000)", "journal_mode(WAL)", "foreign_keys(1)", "synchronous(FULL)"} {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	st := &Store{db: db, seal: s}
	if err := st.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return st, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (v INTEGER NOT NULL)`); err != nil {
		return err
	}
	var v int
	if err := s.db.QueryRow(`SELECT coalesce(max(v), 0) FROM schema_version`).Scan(&v); err != nil {
		return err
	}
	for i := v; i < len(schema); i++ {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(schema[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("schema step %d: %w", i+1, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_version (v) VALUES (?)`, i+1); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Result reports what Apply did.
type Result struct {
	Duplicate bool
	ItemID    int64
	Created   bool
	Reopened  bool
	Resolved  []int64
}

func unix(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Unix()
}

func fromUnix(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return time.Unix(v.Int64, 0)
}

// Apply records an observation and applies the rules' decision to the
// correlated item, all in one transaction. A delivery seen before is a no-op.
func (s *Store) Apply(ctx context.Context, o model.Observation, d model.Decision, now time.Time) (Result, error) {
	var res Result
	refs, err := s.prepareRefs(&o)
	if err != nil {
		return res, err
	}
	keys := append([]string{o.GroupKey()}, o.CorrelationKeys...)
	keysJSON, _ := json.Marshal(o.CorrelationKeys)

	// Only an observation that raises something keeps its content.
	var actor, summary, link []byte
	if d.Action == model.Raise {
		var err error
		if actor, err = s.seal.SealString(fieldActor, model.Truncate(o.Actor, 120)); err != nil {
			return res, err
		}
		if summary, err = s.seal.SealString(fieldSummary, model.Truncate(o.Summary, model.MaxSummary)); err != nil {
			return res, err
		}
		if link, err = s.seal.SealString(fieldLink, o.Link); err != nil {
			return res, err
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()

	ins, err := tx.ExecContext(ctx, `INSERT INTO observations
		(source, account_id, delivery_id, object_id, revision, occurrence_key, occurred_at, received_at,
		 source_state, actor_enc, summary_enc, link_enc, correlation_keys)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT (source, account_id, delivery_id) DO NOTHING`,
		o.Source, o.AccountID, o.DeliveryID, o.ObjectID, o.Revision, o.OccurrenceKey,
		o.OccurredAt.Unix(), now.Unix(), o.SourceState, actor, summary, link, string(keysJSON))
	if err != nil {
		return res, fmt.Errorf("insert observation: %w", err)
	}
	if n, _ := ins.RowsAffected(); n == 0 {
		res.Duplicate = true
		return res, tx.Commit()
	}
	obsID, err := ins.LastInsertId()
	if err != nil {
		return res, err
	}

	switch d.Action {
	case model.Ignore:
	case model.Resolve:
		ids, err := matchItems(ctx, tx, keys)
		if err != nil {
			return res, err
		}
		for _, id := range ids {
			if o.Source == "attn" && o.AccountID == "attn:refs" {
				if len(refs) != 1 || o.RefSnapshot[id] == "" {
					continue
				}
				var n int
				// This comparison and the item update share the write transaction.
				// A ref raised during checker IO must wait for a fresh check.
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM item_refs WHERE item_id=? AND key=? AND generation=?`,
					id, s.refKey(refs[0]), o.RefSnapshot[id]).Scan(&n); err != nil {
					return res, err
				}
				if n == 0 {
					continue
				}
			}
			// Native UID/overdue reconciliation is weaker than a reference
			// check (Seen, rescheduled or filtered is not done). This guard
			// also covers items merged through group or native object keys.
			if o.Source == "imap" || o.Source == "donetick" {
				var n int
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM item_refs WHERE item_id=?`, id).Scan(&n); err != nil {
					return res, err
				}
				if n > 0 {
					continue
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE items SET state='resolved', resolved_at=?, updated_at=? WHERE id=?`,
				now.Unix(), now.Unix(), id); err != nil {
				return res, err
			}
			detail := o.SourceState
			if o.Source == "attn" && o.AccountID == "attn:refs" && len(refs) == 1 {
				detail = refs[0].Scheme
			}
			if err := logEvent(ctx, tx, id, now, "upstream", "resolved", detail); err != nil {
				return res, err
			}
			res.Resolved = append(res.Resolved, id)
		}
	case model.Raise:
		if !d.Kind.Valid() || !d.Severity.Valid() {
			return res, fmt.Errorf("raise with kind %q severity %q", d.Kind, d.Severity)
		}
		ids, err := matchItems(ctx, tx, keys)
		if err != nil {
			return res, err
		}
		if len(ids) == 0 {
			r, err := tx.ExecContext(ctx, `INSERT INTO items
				(observation_ids, obs_count, last_observation_id, source, account_id, kind, reason, severity,
				 due_at, expires_at, created_at, updated_at)
				VALUES (?,1,?,?,?,?,?,?,?,?,?,?)`,
				fmt.Sprintf("[%d]", obsID), obsID, o.Source, o.AccountID, d.Kind, d.Reason, d.Severity,
				unix(d.DueAt), unix(d.ExpiresAt), now.Unix(), now.Unix())
			if err != nil {
				return res, fmt.Errorf("insert item: %w", err)
			}
			res.ItemID, _ = r.LastInsertId()
			res.Created = true
			if err := logEvent(ctx, tx, res.ItemID, now, "rules", "created", string(d.Kind)); err != nil {
				return res, err
			}
		} else {
			res.ItemID = ids[0]
			if res.Reopened, err = addToItem(ctx, tx, res.ItemID, obsID, d, now); err != nil {
				return res, err
			}
		}
		for _, k := range keys {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO item_keys (key, item_id) VALUES (?,?)`, k, res.ItemID); err != nil {
				return res, err
			}
		}
		if err := s.saveRefs(ctx, tx, res.ItemID, refs, now); err != nil {
			return res, err
		}
	}
	return res, tx.Commit()
}

// matchItems returns unresolved items answering to any key, newest first.
func matchItems(ctx context.Context, tx *sql.Tx, keys []string) ([]int64, error) {
	ph := strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")
	args := make([]any, len(keys))
	for i, k := range keys {
		args[i] = k
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT i.id FROM item_keys k JOIN items i ON i.id = k.item_id
		WHERE k.key IN (`+ph+`) AND i.state != 'resolved' ORDER BY i.id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// maxObservationIDs bounds the id list kept on an item; obs_count keeps the total.
const maxObservationIDs = 50

func addToItem(ctx context.Context, tx *sql.Tx, id, obsID int64, d model.Decision, now time.Time) (reopened bool, err error) {
	var idsJSON, state string
	var sev model.Severity
	if err := tx.QueryRowContext(ctx, `SELECT observation_ids, state, severity FROM items WHERE id=?`, id).
		Scan(&idsJSON, &state, &sev); err != nil {
		return false, err
	}
	var ids []int64
	_ = json.Unmarshal([]byte(idsJSON), &ids)
	ids = append(ids, obsID)
	if len(ids) > maxObservationIDs {
		ids = ids[len(ids)-maxObservationIDs:]
	}
	b, _ := json.Marshal(ids)
	// New activity reopens an acknowledged item; a snooze is honoured.
	if state == model.ItemAcked {
		state, reopened = model.ItemOpen, true
	}
	if _, err := tx.ExecContext(ctx, `UPDATE items SET observation_ids=?, obs_count=obs_count+1, last_observation_id=?,
		severity=?, state=?, updated_at=?, due_at=coalesce(?, due_at), expires_at=coalesce(?, expires_at) WHERE id=?`,
		string(b), obsID, model.Max(sev, d.Severity), state, now.Unix(), unix(d.DueAt), unix(d.ExpiresAt), id); err != nil {
		return false, err
	}
	ev := "updated"
	if reopened {
		ev = "reopened"
	}
	return reopened, logEvent(ctx, tx, id, now, "rules", ev, "")
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func logEvent(ctx context.Context, x execer, itemID int64, at time.Time, actor, event, detail string) error {
	_, err := x.ExecContext(ctx, `INSERT INTO item_events (item_id, at, actor, event, detail) VALUES (?,?,?,?,?)`,
		itemID, at.Unix(), actor, event, detail)
	return err
}

// ListFilter selects which items Items returns.
type ListFilter int

const (
	ListOpen     ListFilter = iota // state open
	ListParked                     // acked or snoozed
	ListResolved                   // resolved, newest first
)

const itemColumns = `i.id, i.kind, i.reason, i.severity, i.score, i.score_reason, i.state, i.obs_count,
	i.source, i.account_id, i.created_at, i.updated_at, i.due_at, i.expires_at, i.snoozed_until,
	i.visibility, coalesce(i.household_text, ''), o.actor_enc, o.summary_enc, o.link_enc`

const itemFrom = ` FROM items i LEFT JOIN observations o ON o.id = i.last_observation_id`

const severityOrder = `CASE i.severity WHEN 'urgent' THEN 0 WHEN 'attention' THEN 1 ELSE 2 END`

// Project the same live state for owner and household reads between sweeps.
const notExpired = `(i.expires_at IS NULL OR i.expires_at > :at)`
const openAt = `(i.state='open' OR (i.state='snoozed' AND i.snoozed_until <= :at))`

type scanner interface{ Scan(dest ...any) error }

func (s *Store) scanItem(r scanner) (model.Item, error) {
	var it model.Item
	var score sql.NullFloat64
	var scoreReason sql.NullString
	var created, updated int64
	var due, expires, snoozed sql.NullInt64
	var actor, summary, link []byte
	if err := r.Scan(&it.ID, &it.Kind, &it.Reason, &it.Severity, &score, &scoreReason, &it.State, &it.Count,
		&it.Source, &it.AccountID, &created, &updated, &due, &expires, &snoozed,
		&it.Visibility, &it.HouseholdText, &actor, &summary, &link); err != nil {
		return it, err
	}
	if score.Valid {
		it.Score = &score.Float64
	}
	it.ScoreReason = scoreReason.String
	it.CreatedAt, it.UpdatedAt = time.Unix(created, 0), time.Unix(updated, 0)
	it.DueAt, it.ExpiresAt, it.SnoozedUntil = fromUnix(due), fromUnix(expires), fromUnix(snoozed)
	var err error
	if it.Actor, err = s.seal.OpenString(fieldActor, actor); err != nil {
		return it, err
	}
	if it.Summary, err = s.seal.OpenString(fieldSummary, summary); err != nil {
		return it, err
	}
	if it.Link, err = s.seal.OpenString(fieldLink, link); err != nil {
		return it, err
	}
	return it, nil
}

// Items lists items for the owner UI.
func (s *Store) Items(ctx context.Context, f ListFilter, now time.Time) ([]model.Item, error) {
	return s.ItemsByPriority(ctx, f, now, "")
}

// ItemsByPriority filters before applying the view's history limit.
// An elapsed snooze is open even between sweeps.
func (s *Store) ItemsByPriority(ctx context.Context, f ListFilter, now time.Time, priority model.Severity) ([]model.Item, error) {
	q := `SELECT ` + itemColumns + itemFrom + ` WHERE `
	var args []any
	if priority != "" {
		q += `i.severity = ? AND `
		args = append(args, priority)
	}
	switch f {
	case ListOpen:
		q += notExpired + ` AND ` + openAt + ` ORDER BY ` + severityOrder + `, i.updated_at DESC`
		args = append(args, sql.Named("at", now.Unix()))
	case ListParked:
		q += notExpired + ` AND (i.state='acked' OR (i.state='snoozed' AND i.snoozed_until > :at)) ORDER BY i.updated_at DESC LIMIT 200`
		args = append(args, sql.Named("at", now.Unix()))
	case ListResolved:
		q += `i.state = 'resolved' ORDER BY i.resolved_at DESC LIMIT 50`
	default:
		return nil, errors.New("unknown list")
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Item
	for rows.Next() {
		it, err := s.scanItem(rows)
		if err != nil {
			return nil, err
		}
		if f == ListOpen && it.State == model.ItemSnoozed {
			it.State, it.SnoozedUntil = model.ItemOpen, time.Time{}
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// Item returns one item.
func (s *Store) Item(ctx context.Context, id int64) (model.Item, error) {
	it, err := s.scanItem(s.db.QueryRowContext(ctx, `SELECT `+itemColumns+itemFrom+` WHERE i.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return it, ErrNotFound
	}
	return it, err
}

// setState changes an unresolved item's state and logs who did it.
func (s *Store) setState(ctx context.Context, id int64, now time.Time, event, set string, args ...any) error {
	return s.transition(ctx, id, now, event, set, `state != 'resolved'`, args...)
}

// ReturnToInbox only moves items that are still in Later at write time.
func (s *Store) ReturnToInbox(ctx context.Context, id int64, now time.Time) error {
	return s.transition(ctx, id, now, "returned", `state='open', snoozed_until=NULL`,
		`(state='acked' OR (state='snoozed' AND snoozed_until > :at)) AND (expires_at IS NULL OR expires_at > :at)`)
}

func (s *Store) transition(ctx context.Context, id int64, now time.Time, event, set, guard string, args ...any) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, `UPDATE items SET `+set+`, updated_at=:at WHERE id=:id AND `+guard,
		append(args, sql.Named("at", now.Unix()), sql.Named("id", id))...)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := logEvent(ctx, tx, id, now, "owner", event, ""); err != nil {
		return err
	}
	return tx.Commit()
}

// Ack marks an item seen in attn. It never marks anything read upstream.
func (s *Store) Ack(ctx context.Context, id int64, now time.Time) error {
	return s.setState(ctx, id, now, "acked", `state='acked', snoozed_until=NULL`)
}

// Snooze hides an item until the given time.
func (s *Store) Snooze(ctx context.Context, id int64, until, now time.Time) error {
	if !until.After(now) {
		return errors.New("snooze must end in the future")
	}
	return s.setState(ctx, id, now, "snoozed", `state='snoozed', snoozed_until=?`, until.Unix())
}

// Dismiss resolves an item from the owner UI.
func (s *Store) Dismiss(ctx context.Context, id int64, now time.Time) error {
	return s.setState(ctx, id, now, "dismissed", `state='resolved', resolved_at=?, snoozed_until=NULL`, now.Unix())
}

// MaxHouseholdText bounds the owner-written household line, in runes.
const MaxHouseholdText = 80

// Share makes an item household-visible with owner-written text. Only the
// owner UI calls this; no rule or scorer can.
func (s *Store) Share(ctx context.Context, id int64, text string, now time.Time) error {
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return errors.New("household text is empty")
	}
	if n := len([]rune(text)); n > MaxHouseholdText {
		return fmt.Errorf("household text is %d characters; keep it to %d", n, MaxHouseholdText)
	}
	return s.setState(ctx, id, now, "shared", `visibility='household', household_text=?`, text)
}

// Unshare makes an item private again.
func (s *Store) Unshare(ctx context.Context, id int64, now time.Time) error {
	return s.setState(ctx, id, now, "unshared", `visibility='private', household_text=NULL`)
}

// SetScore records a scorer's output. Visibility is not reachable from here.
func (s *Store) SetScore(ctx context.Context, id int64, score float64, reason string, sev model.Severity) error {
	_, err := s.db.ExecContext(ctx, `UPDATE items SET score=?, score_reason=?, severity=coalesce(nullif(?, ''), severity) WHERE id=?`,
		score, model.Truncate(reason, 200), string(sev), id)
	return err
}

// Sweep wakes snoozed items whose time has come and resolves expired ones.
func (s *Store) Sweep(ctx context.Context, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, step := range []struct{ sel, set, event string }{
		{`state='snoozed' AND snoozed_until <= ?`, `state='open', snoozed_until=NULL`, "woke"},
		{`state!='resolved' AND expires_at IS NOT NULL AND expires_at <= ?`, `state='resolved', resolved_at=` + fmt.Sprint(now.Unix()), "expired"},
	} {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM items WHERE `+step.sel, now.Unix())
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE items SET `+step.set+`, updated_at=? WHERE id=?`, now.Unix(), id); err != nil {
				return err
			}
			if err := logEvent(ctx, tx, id, now, "sweep", step.event, ""); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// OpenObjects returns the object ids of observations behind unresolved items
// of one account, for connectors that reconcile upstream state.
func (s *Store) OpenObjects(ctx context.Context, accountID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT o.object_id FROM items i
		JOIN json_each(i.observation_ids) j JOIN observations o ON o.id = j.value
		WHERE i.state != 'resolved' AND o.account_id = ?`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
