package busy

import (
	"context"
	"errors"
	"testing"
	"time"
)

var t0 = time.Date(2026, 10, 27, 9, 0, 0, 0, time.UTC)

func b(startH, endH float64) Block {
	return Block{Start: t0.Add(time.Duration(startH * float64(time.Hour))), End: t0.Add(time.Duration(endH * float64(time.Hour)))}
}

func TestMerge(t *testing.T) {
	got := Merge([]Block{b(3, 4), b(0, 1), b(0.5, 2), b(2, 2.5), b(5, 5)})
	want := []Block{b(0, 2.5), b(3, 4)}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if !got[i].Start.Equal(want[i].Start) || !got[i].End.Equal(want[i].End) {
			t.Fatalf("block %d: got %v, want %v", i, got[i], want[i])
		}
	}
}

func TestServiceCachesAndMergesAcrossSources(t *testing.T) {
	calls := 0
	s := &Service{TTL: 5 * time.Minute, Horizon: 14 * 24 * time.Hour,
		Sources: func(context.Context) ([]Source, error) {
			return []Source{
				{Account: "a", Busy: func(context.Context, time.Time, time.Time) ([]Block, error) { calls++; return []Block{b(0, 1)}, nil }},
				{Account: "b", Busy: func(context.Context, time.Time, time.Time) ([]Block, error) { calls++; return []Block{b(0.5, 2)}, nil }},
			}, nil
		}}
	blocks, at, err := s.Blocks(context.Background(), t0, nil)
	if err != nil || len(blocks) != 1 || !blocks[0].End.Equal(b(0, 2).End) || !at.Equal(t0) {
		t.Fatalf("%v %v %v", blocks, at, err)
	}
	_, _, _ = s.Blocks(context.Background(), t0.Add(time.Minute), nil)
	if calls != 2 {
		t.Fatalf("cache missed: %d calls", calls)
	}
	_, _, _ = s.Blocks(context.Background(), t0.Add(6*time.Minute), nil)
	if calls != 4 {
		t.Fatalf("cache never expired: %d calls", calls)
	}
}

func TestServiceKeepsLastGoodOnFailure(t *testing.T) {
	fail := false
	s := &Service{TTL: time.Minute, Horizon: 24 * time.Hour,
		Sources: func(context.Context) ([]Source, error) {
			return []Source{{Account: "a", Busy: func(context.Context, time.Time, time.Time) ([]Block, error) {
				if fail {
					return nil, errors.New("google down")
				}
				return []Block{b(1, 2)}, nil
			}}}, nil
		}}
	_, _, _ = s.Blocks(context.Background(), t0, nil)
	fail = true
	blocks, at, err := s.Blocks(context.Background(), t0.Add(2*time.Minute), nil)
	if err != nil || len(blocks) != 1 || !at.Equal(t0) {
		t.Fatalf("after failure: %v %v %v", blocks, at, err)
	}
}

// A failing upstream must not be retried on every page view.
func TestFailedRefreshesAreThrottled(t *testing.T) {
	calls := 0
	s := &Service{TTL: 5 * time.Minute, Horizon: time.Hour,
		Sources: func(context.Context) ([]Source, error) {
			return []Source{{Account: "a", Busy: func(context.Context, time.Time, time.Time) ([]Block, error) {
				calls++
				return nil, errors.New("google down")
			}}}, nil
		}}
	for i := 0; i < 10; i++ {
		if _, _, err := s.Blocks(context.Background(), t0.Add(time.Duration(i)*time.Second), nil); err == nil {
			t.Fatal("a failure with no cached answer must be an error")
		}
	}
	if calls != 1 {
		t.Fatalf("upstream called %d times within one TTL", calls)
	}
	_, _, _ = s.Blocks(context.Background(), t0.Add(6*time.Minute), nil)
	if calls != 2 {
		t.Fatalf("no retry after the TTL: %d calls", calls)
	}
}

// A link that names calendars sees only their blocks; one refresh serves every link.
func TestBlocksForChosenCalendars(t *testing.T) {
	calls := 0
	s := &Service{TTL: 5 * time.Minute, Horizon: 14 * 24 * time.Hour,
		Sources: func(context.Context) ([]Source, error) {
			return []Source{
				{Account: "caldav:personal", Busy: func(context.Context, time.Time, time.Time) ([]Block, error) {
					calls++
					return []Block{b(0, 1)}, nil
				}},
				{Account: "gcal:work", Busy: func(context.Context, time.Time, time.Time) ([]Block, error) {
					calls++
					return []Block{b(0.5, 2), b(3, 4)}, nil
				}},
			}, nil
		}}
	ctx := context.Background()
	all, _, err := s.Blocks(ctx, t0, nil)
	if err != nil || len(all) != 2 || !all[0].End.Equal(b(0, 2).End) {
		t.Fatalf("all calendars: %v %v", all, err)
	}
	mine, _, err := s.Blocks(ctx, t0, []string{"caldav:personal"})
	if err != nil || len(mine) != 1 || !mine[0].End.Equal(b(0, 1).End) {
		t.Fatalf("one calendar: %v %v", mine, err)
	}
	if calls != 2 {
		t.Fatalf("%d upstream calls for two links within one TTL", calls)
	}
	// A link whose calendars are all gone must not look free.
	if gone, _, err := s.Blocks(ctx, t0, []string{"ics:removed"}); err == nil {
		t.Fatalf("a link with no remaining calendar answered %v", gone)
	}
}

// Every calendar a link names must be readable: a missing one would make
// its busy times look free.
func TestBlocksNeedEveryChosenCalendar(t *testing.T) {
	s := &Service{TTL: time.Minute, Horizon: 24 * time.Hour,
		Sources: func(context.Context) ([]Source, error) {
			return []Source{{Account: "caldav:a", Busy: func(context.Context, time.Time, time.Time) ([]Block, error) { return nil, nil }}}, nil
		}}
	if bs, _, err := s.Blocks(context.Background(), t0, []string{"caldav:a", "ics:b"}); err == nil {
		t.Fatalf("a link missing one of its calendars answered %v", bs)
	}
	if _, _, err := s.Blocks(context.Background(), t0, []string{"caldav:a"}); err != nil {
		t.Fatalf("an empty calendar is free, not missing: %v", err)
	}
}

// The last good answer is served through short outages only.
func TestStaleAnswerExpires(t *testing.T) {
	fail := false
	s := &Service{TTL: time.Minute, MaxStale: time.Hour, Horizon: 24 * time.Hour,
		Sources: func(context.Context) ([]Source, error) {
			return []Source{{Account: "a", Busy: func(context.Context, time.Time, time.Time) ([]Block, error) {
				if fail {
					return nil, errors.New("calendar down")
				}
				return nil, nil
			}}}, nil
		}}
	_, _, _ = s.Blocks(context.Background(), t0, nil)
	fail = true
	if _, _, err := s.Blocks(context.Background(), t0.Add(59*time.Minute), nil); err != nil {
		t.Fatalf("within MaxStale: %v", err)
	}
	if _, _, err := s.Blocks(context.Background(), t0.Add(61*time.Minute), nil); err == nil {
		t.Fatal("an answer older than MaxStale was served")
	}
}
