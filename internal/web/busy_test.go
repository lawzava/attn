package web

import (
	"testing"
	"time"

	"github.com/lawzava/attn/internal/busy"
)

func TestDaysSplitsAtMidnight(t *testing.T) {
	loc, _ := time.LoadLocation("Europe/Helsinki")
	from := time.Date(2026, 10, 27, 15, 0, 0, 0, loc)
	d := days([]busy.Block{{Start: time.Date(2026, 10, 27, 22, 0, 0, 0, loc), End: time.Date(2026, 10, 28, 1, 30, 0, 0, loc)}}, from, loc)
	if len(d) != busyDays || d[0].Label != "Tue 27 Oct" {
		t.Fatalf("days %+v", d[:2])
	}
	if len(d[0].Ranges) != 1 || d[0].Ranges[0] != "22:00–24:00" || len(d[1].Ranges) != 1 || d[1].Ranges[0] != "00:00–01:30" {
		t.Fatalf("split %v / %v", d[0].Ranges, d[1].Ranges)
	}
	if len(d[2].Ranges) != 0 {
		t.Fatal("free day has ranges")
	}
}
