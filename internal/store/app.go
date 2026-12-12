package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/lawzava/attn/internal/model"
)

// AppState reads only the lifecycle state of the latest generation. Owner
// actions on active items never leave the database through this query.
func (s *Store) AppState(ctx context.Context, sender, group string) (string, error) {
	o := model.Observation{Source: "app", AccountID: "app:" + sender, OccurrenceKey: group}
	var state string
	err := s.db.QueryRowContext(ctx, `SELECT CASE WHEN i.state='resolved' THEN 'resolved' ELSE 'active' END
		FROM item_keys k JOIN items i ON i.id=k.item_id
		WHERE k.key=? AND i.account_id=? AND i.source='app'
		ORDER BY i.id DESC LIMIT 1`, o.GroupKey(), o.AccountID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return state, err
}
