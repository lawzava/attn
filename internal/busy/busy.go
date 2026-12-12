// Package busy computes the owner's busy times for the public free/busy
// link. A block carries only a start and an end: no title, attendee or
// calendar name can reach it.
package busy

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

// Block is one busy interval.
type Block struct {
	Start, End time.Time
}

// Source returns busy blocks between from and to for one calendar account.
type Source struct {
	Account string
	Busy    func(ctx context.Context, from, to time.Time) ([]Block, error)
}

// ErrNoCalendar means no connected calendar matches the request.
var ErrNoCalendar = errors.New("no connected calendar")

// Merge sorts blocks and joins overlapping or touching ones. Empty blocks are dropped.
func Merge(in []Block) []Block {
	var bs []Block
	for _, b := range in {
		if b.End.After(b.Start) {
			bs = append(bs, b)
		}
	}
	sort.Slice(bs, func(i, j int) bool { return bs[i].Start.Before(bs[j].Start) })
	var out []Block
	for _, b := range bs {
		if n := len(out); n > 0 && !b.Start.After(out[n-1].End) {
			if b.End.After(out[n-1].End) {
				out[n-1].End = b.End
			}
			continue
		}
		out = append(out, b)
	}
	return out
}

// Service caches merged busy blocks so public page views cannot drive
// upstream calls: at most one refresh per TTL.
type Service struct {
	TTL     time.Duration
	Horizon time.Duration
	// MaxStale bounds how long the last good answer is served while
	// refreshes fail; after it, Blocks reports the error. 0 means no bound.
	MaxStale time.Duration
	// Sources lists the current sources (enabled, connected calendars).
	Sources func(ctx context.Context) ([]Source, error)

	mu        sync.Mutex
	byAccount map[string][]Block // last good blocks per account
	at        time.Time          // last successful refresh
	tried     time.Time          // last refresh attempt, successful or not
	lastErr   error
}

// Blocks returns busy blocks from now to now+Horizon and when they were
// fetched, for the given calendar accounts or, when accounts is empty, for
// all of them. While refreshes fail it serves the last good answer, for up to
// MaxStale.
func (s *Service) Blocks(ctx context.Context, now time.Time, accounts []string) ([]Block, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// One upstream attempt per TTL, whatever its outcome: a failing calendar
	// must not be hit again on every page view.
	if s.tried.IsZero() || now.Sub(s.tried) >= s.TTL {
		s.refresh(ctx, now)
	}
	if s.at.IsZero() || (s.MaxStale > 0 && now.Sub(s.at) > s.MaxStale) {
		if s.lastErr == nil {
			return nil, time.Time{}, ErrNoCalendar
		}
		return nil, time.Time{}, s.lastErr
	}
	if len(accounts) == 0 {
		var all []Block
		for _, bs := range s.byAccount {
			all = append(all, bs...)
		}
		return Merge(all), s.at, nil
	}
	var picked []Block
	for _, id := range accounts {
		bs, ok := s.byAccount[id]
		// A missing calendar would make its busy times look free.
		if !ok {
			return nil, time.Time{}, ErrNoCalendar
		}
		picked = append(picked, bs...)
	}
	return Merge(picked), s.at, nil
}

func (s *Service) refresh(ctx context.Context, now time.Time) {
	s.tried = now
	sources, err := s.Sources(ctx)
	if err == nil && len(sources) == 0 {
		err = ErrNoCalendar
	}
	by := map[string][]Block{}
	for _, src := range sources {
		if err != nil {
			break
		}
		var bs []Block
		if bs, err = src.Busy(ctx, now, now.Add(s.Horizon)); err == nil {
			// Present even when empty: a calendar with no events is free, not gone.
			by[src.Account] = append(by[src.Account], bs...)
		}
	}
	if err != nil {
		s.lastErr = err
		return
	}
	s.byAccount, s.at, s.lastErr = by, now, nil
}
