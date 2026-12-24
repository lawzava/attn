package calsync

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/connector/connectortest"
	"github.com/lawzava/attn/internal/ical"
	"github.com/lawzava/attn/internal/model"
)

type feed struct {
	mu  sync.Mutex
	ics string
	n   int
}

func (f *feed) set(s string) { f.mu.Lock(); f.ics = s; f.mu.Unlock() }

func (f *feed) fetch(ctx context.Context) ([]ical.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return ical.Parse(strings.NewReader(f.ics), time.UTC, []string{"me@example.org"})
}

func ts(t time.Time) string { return t.UTC().Format("20060102T150405Z") }

func vevent(uid, summary string, start, end time.Time, extra string) string {
	return fmt.Sprintf("BEGIN:VEVENT\r\nUID:%s\r\nDTSTART:%s\r\nDTEND:%s\r\nSUMMARY:%s\r\n%sEND:VEVENT\r\n", uid, ts(start), ts(end), summary, extra)
}

func cal(events ...string) string {
	return "BEGIN:VCALENDAR\r\n" + strings.Join(events, "") + "END:VCALENDAR\r\n"
}

func bySummary(items []model.Item, s string) *model.Item {
	for i := range items {
		if strings.HasSuffix(items[i].Summary, s) {
			return &items[i]
		}
	}
	return nil
}

const needs = "ORGANIZER;CN=Casey:mailto:casey@example.com\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:me@example.org\r\n"

func TestCalendarItems(t *testing.T) {
	// A fixed midday clock: "today" must not cross midnight while the test runs.
	n := time.Now().UTC()
	now := time.Date(n.Year(), n.Month(), n.Day(), 12, 0, 0, 0, time.UTC)
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	later := now.Add(2 * time.Hour)
	if !later.Before(day.AddDate(0, 0, 1)) { // keep "today" meaningful near midnight
		later = now.Add(15 * time.Minute)
	}
	f := &feed{}
	f.set(cal(
		vevent("inv@x", "Planning", now.Add(72*time.Hour), now.Add(73*time.Hour), needs),
		vevent("std@x", "Standup", later, later.Add(30*time.Minute), "ATTENDEE;PARTSTAT=ACCEPTED:mailto:me@example.org\r\n"),
		vevent("soon@x", "1:1 with Casey", now.Add(5*time.Minute), now.Add(35*time.Minute), ""),
		vevent("free@x", "Focus (free)", now.Add(6*time.Minute), now.Add(60*time.Minute), "TRANSP:TRANSPARENT\r\n"),
		vevent("no@x", "Declined thing", now.Add(7*time.Minute), now.Add(60*time.Minute), "ATTENDEE;PARTSTAT=DECLINED:mailto:me@example.org\r\n"),
	))
	sink := connectortest.New(t, "caldav", "caldav:mailbox")
	s := &Syncer{Fetch: f.fetch, Loc: time.UTC, Every: 30 * time.Millisecond, Link: func(ical.Event) string { return "https://dav.example/cal" }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	sink.Now = func() time.Time { return now }
	env := sink.Env("", nil)
	go func() { done <- s.Run(ctx, env) }()

	connectortest.Eventually(t, "first poll", func() bool { return len(sink.Open(t)) == 2 })
	items := sink.Open(t)
	inv, soon := bySummary(items, "Planning"), bySummary(items, "1:1 with Casey")
	if inv == nil || inv.Kind != model.KindInvite || inv.Actor != "Casey" {
		t.Fatalf("invite %+v", items)
	}
	if soon == nil || soon.Kind != model.KindEventSoon || soon.Severity != model.Urgent || soon.ExpiresAt.IsZero() {
		t.Fatalf("soon %+v", items)
	}
	if bySummary(items, "Standup") != nil {
		t.Fatal("first poll raised an unchanged event")
	}

	// Today's standup moves and the invite is accepted.
	f.set(cal(
		vevent("inv@x", "Planning", now.Add(72*time.Hour), now.Add(73*time.Hour), "ATTENDEE;PARTSTAT=ACCEPTED:mailto:me@example.org\r\n"),
		vevent("std@x", "Standup", later.Add(15*time.Minute), later.Add(45*time.Minute), "ATTENDEE;PARTSTAT=ACCEPTED:mailto:me@example.org\r\n"),
		vevent("soon@x", "1:1 with Casey", now.Add(5*time.Minute), now.Add(35*time.Minute), ""),
	))
	connectortest.Eventually(t, "change and acceptance", func() bool {
		items := sink.Open(t)
		ch := bySummary(items, "Standup")
		return bySummary(items, "Planning") == nil && ch != nil && ch.Kind == model.KindEventChanged
	})

	// The 1:1 disappears from the calendar: reported as removed today.
	f.set(cal(vevent("std@x", "Standup", later.Add(15*time.Minute), later.Add(45*time.Minute), "ATTENDEE;PARTSTAT=ACCEPTED:mailto:me@example.org\r\n")))
	connectortest.Eventually(t, "removal", func() bool {
		for _, it := range sink.Open(t) {
			if it.Kind == model.KindEventChanged && strings.Contains(it.Summary, "removed") {
				return true
			}
		}
		return false
	})
	if strings.Contains(sink.Cursor(), "Standup") || strings.Contains(sink.Cursor(), "Casey") {
		t.Fatalf("cursor holds event text: %s", sink.Cursor())
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestBusyBlocks(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	events, _ := ical.Parse(strings.NewReader(cal(
		vevent("a@x", "Busy", now.Add(time.Hour), now.Add(2*time.Hour), ""),
		vevent("b@x", "Free", now.Add(3*time.Hour), now.Add(4*time.Hour), "TRANSP:TRANSPARENT\r\n"),
		vevent("c@x", "Declined", now.Add(5*time.Hour), now.Add(6*time.Hour), "ATTENDEE;PARTSTAT=DECLINED:mailto:me@example.org\r\n"),
	)), time.UTC, []string{"me@example.org"})
	got := Busy(events, now, now.Add(24*time.Hour))
	if len(got) != 1 || !got[0].Start.Equal(now.Add(time.Hour)) {
		t.Fatalf("busy %+v", got)
	}
}

// An event that ended earlier today is still today's, not "removed".
func TestFinishedEventIsNotReportedRemoved(t *testing.T) {
	day := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	f := &feed{}
	f.set(cal(vevent("morning@x", "Standup", day.Add(9*time.Hour), day.Add(9*time.Hour+15*time.Minute), "")))
	sink := connectortest.New(t, "ics", "ics:cal")
	s := &Syncer{Fetch: f.fetch, Loc: time.UTC}
	env := sink.Env("", nil)
	var cur cursor
	for _, at := range []time.Time{day.Add(8 * time.Hour), day.Add(11 * time.Hour)} {
		env.Now = func() time.Time { return at }
		events, _ := f.fetch(context.Background())
		if err := s.apply(context.Background(), env, events, &cur); err != nil {
			t.Fatal(err)
		}
	}
	if items := sink.Open(t); len(items) != 0 {
		t.Fatalf("finished event raised %+v", items)
	}
	if strings.Contains(sink.Cursor(), "morning@x") {
		t.Fatalf("cursor holds a raw UID: %s", sink.Cursor())
	}
}

// A cursor from another format is a fresh baseline, not a list of removals.
func TestUnknownCursorVersionIsABaseline(t *testing.T) {
	day := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	f := &feed{}
	f.set(cal(vevent("a@x", "Standup", day.Add(15*time.Hour), day.Add(16*time.Hour), "")))
	sink := connectortest.New(t, "ics", "ics:cal")
	env := sink.Env("", nil)
	env.Now = func() time.Time { return day.Add(9 * time.Hour) }
	cur := cursor{Day: "2026-10-28", FP: map[string]string{"a@x/": "oldhash"}}
	events, _ := f.fetch(context.Background())
	if err := (&Syncer{Fetch: f.fetch, Loc: time.UTC}).apply(context.Background(), env, events, &cur); err != nil {
		t.Fatal(err)
	}
	if items := sink.Open(t); len(items) != 0 {
		t.Fatalf("legacy cursor raised %+v", items)
	}
}
