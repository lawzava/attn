package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/ref"
)

const fieldRef = "item_refs.locator"

func (s *Store) refKey(r ref.Ref) string {
	loc := r.Locator
	if r.Scheme == "mail" {
		loc = s.seal.Index("ref:mail", loc)
	}
	return "ref:" + r.Scheme + ":" + loc
}

// prepareRefs runs at the final persistence boundary, including direct Apply
// callers. Message-IDs never enter a plaintext key or observation column.
func (s *Store) prepareRefs(o *model.Observation) ([]ref.Ref, error) {
	refs, err := ref.Normalize(o.Refs)
	if err != nil {
		return nil, err
	}
	o.CorrelationKeys = slices.Clone(o.CorrelationKeys)
	for _, r := range refs {
		o.CorrelationKeys = append(o.CorrelationKeys, s.refKey(r))
	}
	if o.Source == "imap" {
		if strings.HasPrefix(o.OccurrenceKey, "thread/") {
			thread := strings.TrimPrefix(o.OccurrenceKey, "thread/")
			if r, err := ref.Parse("mail:" + thread); err == nil {
				thread = r.Locator
			}
			o.OccurrenceKey = "thread/" + s.seal.Index("imap:thread", thread)
		}
		if o.MailMessageID != "" {
			if r, err := ref.Parse("mail:" + o.MailMessageID); err == nil {
				o.CorrelationKeys = append(o.CorrelationKeys, s.refKey(r))
			}
		}
	}
	return refs, nil
}

func (s *Store) saveRefs(ctx context.Context, tx *sql.Tx, id int64, refs []ref.Ref, now time.Time) error {
	for _, r := range refs {
		key := s.refKey(r)
		enc, err := s.seal.SealString(fmt.Sprintf("%s/%d/%s", fieldRef, id, key), r.Locator)
		if err != nil {
			return err
		}
		// Random generations avoid ABA even if retention reuses an item id.
		if _, err := tx.ExecContext(ctx, `INSERT INTO item_refs(item_id,key,scheme,locator_enc,generation,raised_at) VALUES(?,?,?,?,?,?)
		 ON CONFLICT(item_id,key) DO UPDATE SET generation=excluded.generation,raised_at=excluded.raised_at,seen_open_at=NULL`, id, key, r.Scheme, enc, rand.Text(), now.UnixNano()); err != nil {
			return err
		}
	}
	return nil
}

// OpenRef is a check target. CreatedAt is the newest explicit reference raise
// across live items, so older completion cannot close a newly attached alert.
// Snapshot identifies exactly the attachments whose state the check covers.
type OpenRef struct {
	Key       string
	Ref       ref.Ref
	CreatedAt time.Time
	Snapshot  map[int64]string
	// SeenSnapshot is the subset with prior Open evidence in this generation.
	SeenSnapshot map[int64]string
}

// OpenRefs lists a bounded, stable page across open, acked and snoozed items.
func (s *Store) OpenRefs(ctx context.Context, limit int) ([]OpenRef, error) {
	return s.OpenRefsAfter(ctx, "", limit)
}

func (s *Store) OpenRefsAfter(ctx context.Context, after string, limit int) ([]OpenRef, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.item_id,r.key,r.scheme,r.locator_enc,r.generation,r.raised_at,r.seen_open_at
	 FROM item_refs r JOIN items i ON i.id=r.item_id WHERE i.state!='resolved' AND r.key IN (
	 SELECT DISTINCT r2.key FROM item_refs r2 JOIN items i2 ON i2.id=r2.item_id
	 WHERE i2.state!='resolved' AND r2.key>? ORDER BY r2.key LIMIT ?)
	 ORDER BY r.key,r.item_id`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OpenRef
	for rows.Next() {
		var r OpenRef
		var id, created int64
		var generation string
		var seen sql.NullInt64
		var enc []byte
		if err := rows.Scan(&id, &r.Key, &r.Ref.Scheme, &enc, &generation, &created, &seen); err != nil {
			return nil, err
		}
		loc, err := s.seal.Open(fmt.Sprintf("%s/%d/%s", fieldRef, id, r.Key), enc)
		if err != nil {
			return nil, err
		}
		r.Ref.Locator, r.CreatedAt = string(loc), time.Unix(0, created)
		if len(out) > 0 && out[len(out)-1].Key == r.Key {
			previous := &out[len(out)-1]
			previous.Snapshot[id] = generation
			if seen.Valid {
				previous.SeenSnapshot[id] = generation
			}
			if r.CreatedAt.After(previous.CreatedAt) {
				previous.CreatedAt = r.CreatedAt
			}
			continue
		}
		r.Snapshot = map[int64]string{id: generation}
		r.SeenSnapshot = map[int64]string{}
		if seen.Valid {
			r.SeenSnapshot[id] = generation
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// MarkRefOpen records presence only for the exact checked generations. Rotating
// a generation resets this proof; delayed upstream IO cannot restore stale proof.
func (s *Store) MarkRefOpen(ctx context.Context, target OpenRef, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for id, generation := range target.Snapshot {
		if _, err := tx.ExecContext(ctx, `UPDATE item_refs SET seen_open_at=coalesce(seen_open_at,?)
		 WHERE item_id=? AND key=? AND generation=? AND item_id IN (SELECT id FROM items WHERE state!='resolved')`,
			now.UnixNano(), id, target.Key, generation); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type RefStatus struct {
	Scheme    string
	LastOK    time.Time
	LastError string
}

// MarkRefStatus accepts fixed error categories only; never pass source errors.
func (s *Store) MarkRefStatus(ctx context.Context, scheme string, ok bool, now time.Time) error {
	var at any
	msg := "upstream unknown"
	if ok {
		at, msg = now.Unix(), ""
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO ref_status(scheme,last_ok,last_error) VALUES(?,?,?)
	 ON CONFLICT(scheme) DO UPDATE SET last_ok=coalesce(excluded.last_ok,ref_status.last_ok),last_error=excluded.last_error`, scheme, at, msg)
	return err
}

func (s *Store) RefStatuses(ctx context.Context) ([]RefStatus, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT scheme,last_ok,last_error FROM ref_status ORDER BY scheme`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RefStatus
	for rows.Next() {
		var v RefStatus
		var at sql.NullInt64
		if err := rows.Scan(&v.Scheme, &at, &v.LastError); err != nil {
			return nil, err
		}
		v.LastOK = fromUnix(at)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) verifyRefs(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT item_id,key,locator_enc FROM item_refs`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var key string
		var enc []byte
		if err := rows.Scan(&id, &key, &enc); err != nil {
			return err
		}
		if _, err := s.seal.Open(fmt.Sprintf("%s/%d/%s", fieldRef, id, key), enc); err != nil {
			return err
		}
	}
	return rows.Err()
}
