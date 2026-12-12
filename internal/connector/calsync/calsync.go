// Package calsync turns calendar snapshots (from an ICS feed or CalDAV) into
// attention items. Each poll reads the current events and raises:
//
//   - invites the owner has not answered and does not organize (resolved when
//     answered or gone),
//   - events starting within ten minutes (expiring when they end),
//   - changes to and removals of today's events, found by comparing today's
//     events with the previous poll.
//
// The cursor keeps only hashes of today's events, never their text.
package calsync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/busy"
	"github.com/lawzava/attn/internal/connector"
	"github.com/lawzava/attn/internal/ical"
	"github.com/lawzava/attn/internal/model"
)

// Syncer polls one calendar source.
type Syncer struct {
	Fetch func(ctx context.Context) ([]ical.Event, error)
	Loc   *time.Location
	Every time.Duration
	// Link returns a link for an event, or "".
	Link func(ical.Event) string
}

const (
	soonWindow   = 10 * time.Minute
	inviteWindow = 90 * 24 * time.Hour
)

// cursorVersion changes whenever the meaning of FP keys changes; an older
// cursor is then a fresh baseline instead of a list of removals.
const cursorVersion = 2

type cursor struct {
	V   int               `json:"v"`
	Day string            `json:"day"` // local date the hashes belong to
	FP  map[string]string `json:"fp"`  // hashed event key -> hash of its time, title and status
}

// rid formats a recurrence id the way the Google connector does, so the same
// event merges across sources.
func rid(e ical.Event) string {
	if e.RecurrenceID.IsZero() {
		return ""
	}
	return e.RecurrenceID.UTC().Format("20060102T150405Z")
}

func key(e ical.Event) string { return e.UID + "/" + rid(e) }

func fingerprint(e ical.Event) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%d|%d|%t|%s|%s", e.StartTime.Unix(), e.End().Unix(), e.AllDay, e.Summary, e.MyStatus)))
	return hex.EncodeToString(h[:8])
}

// Run implements connector.Connector's loop for a calendar source.
func (s *Syncer) Run(ctx context.Context, env connector.Env) error {
	var cur cursor
	_ = json.Unmarshal([]byte(env.Account.Cursor), &cur)
	t := time.NewTicker(s.Every)
	defer t.Stop()
	for {
		if err := env.Budget.Wait(ctx); err != nil {
			return nil
		}
		events, err := s.Fetch(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if err := s.apply(ctx, env, events, &cur); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		env.Sink.OK(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-env.Kick:
		}
	}
}

func (s *Syncer) obs(e ical.Event, now time.Time) model.Observation {
	k := key(e)
	o := model.Observation{ObjectID: k, OccurredAt: now, Summary: e.Summary, Actor: e.Organizer,
		CorrelationKeys: []string{"ical:" + k}}
	if s.Link != nil {
		o.Link = s.Link(e)
	}
	return o
}

func (s *Syncer) apply(ctx context.Context, env connector.Env, events []ical.Event, cur *cursor) error {
	now := env.Now()
	local := now.In(s.Loc)
	dayStart := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, s.Loc)
	dayEnd := dayStart.AddDate(0, 0, 1)
	occ := ical.Expand(events, now.Add(-time.Hour), now.Add(inviteWindow))

	// Invites: one item per series, keyed by UID.
	pending := map[string]bool{}
	for _, e := range occ {
		if e.MyStatus != "NEEDS-ACTION" || e.OrganizerMe || !e.StartTime.After(now) || e.UID == "" {
			continue
		}
		obj := "invite/" + e.UID
		if pending[obj] {
			continue
		}
		pending[obj] = true
		o := s.obs(e, now)
		o.ObjectID, o.OccurrenceKey = obj, obj
		o.DeliveryID = fmt.Sprintf("invite/%s/%d", e.UID, e.Sequence)
		o.SourceState, o.Kind = model.StateNew, model.KindInvite
		if _, err := env.Sink.Ingest(ctx, o); err != nil {
			return err
		}
	}
	open, err := env.Sink.OpenObjects(ctx)
	if err != nil {
		return err
	}
	for _, obj := range open {
		if strings.HasPrefix(obj, "invite/") && !pending[obj] {
			if _, err := env.Sink.Ingest(ctx, model.Observation{DeliveryID: fmt.Sprintf("answered/%s/%d", obj, now.Unix()),
				ObjectID: obj, OccurrenceKey: obj, SourceState: model.StateDeclined, OccurredAt: now}); err != nil {
				return err
			}
		}
	}

	// Starting soon.
	for _, e := range occ {
		if e.AllDay || e.Transparent || e.MyStatus == "DECLINED" || !e.StartTime.After(now) || e.StartTime.Sub(now) > soonWindow {
			continue
		}
		o := s.obs(e, now)
		o.DeliveryID = fmt.Sprintf("soon/%s/%d", key(e), e.StartTime.Unix())
		o.OccurrenceKey = "soon/" + key(e)
		o.SourceState, o.Kind, o.DueAt, o.ExpiresAt = model.StateNew, model.KindEventSoon, e.StartTime, e.End()
		if _, err := env.Sink.Ingest(ctx, o); err != nil {
			return err
		}
	}

	// Today's changes, against the previous poll of the same day. The
	// snapshot covers the whole local day, so an event that already ended is
	// still "today's" and never looks removed. Keys are hashed: the cursor is
	// not encrypted and must not hold UIDs or titles.
	today := map[string]string{}
	byKey := map[string]ical.Event{}
	for _, e := range ical.Expand(events, dayStart, dayEnd) {
		hk := hashKey(key(e))
		today[hk], byKey[hk] = fingerprint(e), e
	}
	dayID := dayStart.Format("2006-01-02")
	if cur.V == cursorVersion && cur.Day == dayID && cur.FP != nil {
		for k, fp := range today {
			prev, seen := cur.FP[k]
			e := byKey[k]
			if !seen || prev == fp || e.OrganizerMe || !e.End().After(now) {
				continue
			}
			o := s.obs(e, now)
			o.DeliveryID = "changed/" + k + "/" + fp
			o.OccurrenceKey = "event/" + k // k is the hashed key, shared with removals
			o.SourceState, o.Kind, o.Severity = model.StateNew, model.KindEventChanged, model.Attention
			o.Summary = "Changed: " + e.Summary
			if _, err := env.Sink.Ingest(ctx, o); err != nil {
				return err
			}
		}
		for k, fp := range cur.FP {
			if _, still := today[k]; still {
				continue
			}
			if _, err := env.Sink.Ingest(ctx, model.Observation{DeliveryID: "removed/" + k + "/" + fp, ObjectID: "event/" + k,
				OccurrenceKey: "event/" + k, OccurredAt: now, SourceState: model.StateNew, Kind: model.KindEventChanged,
				Severity: model.Attention, Summary: "An event today was removed from the calendar"}); err != nil {
				return err
			}
		}
	}
	*cur = cursor{V: cursorVersion, Day: dayID, FP: today}
	b, _ := json.Marshal(cur)
	return env.Sink.SaveCursor(ctx, string(b))
}

// Busy returns busy blocks between from and to: free (transparent) and
// declined events do not count. Only times leave this function.
func Busy(events []ical.Event, from, to time.Time) []busy.Block {
	var out []busy.Block
	for _, e := range ical.Expand(events, from, to) {
		if e.Transparent || e.MyStatus == "DECLINED" {
			continue
		}
		out = append(out, busy.Block{Start: e.StartTime, End: e.End()})
	}
	return out
}

func hashKey(k string) string {
	h := sha256.Sum256([]byte("calsync/" + k))
	return hex.EncodeToString(h[:12])
}
