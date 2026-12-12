package ical

import (
	"sort"
	"strings"
	"testing"
	"time"
)

// helsinkiLoc is the household zone the fixtures are written for.
var helsinkiLoc, _ = time.LoadLocation("Europe/Helsinki")

func TestExpandRecurring(t *testing.T) {
	loc := helsinkiLoc
	winStart := time.Date(2026, 6, 15, 0, 0, 0, 0, loc) // Monday
	winEnd := winStart.AddDate(0, 0, 7)                 // exclusive: next Monday
	day := func(offset, h int) time.Time {
		return time.Date(2026, 6, 15+offset, h, 0, 0, 0, loc)
	}
	base := func(start time.Time, rule string, ex ...time.Time) Event {
		return Event{Summary: "R", StartTime: start, rrule: rule, exDates: ex}
	}
	expand := func(e Event) []Event {
		return expandRecurring(e, winStart, winEnd)
	}

	t.Run("daily fills every window day", func(t *testing.T) {
		got := expand(base(day(0, 9), "FREQ=DAILY"))
		if len(got) != 7 {
			t.Fatalf("daily = %d occurrences, want 7", len(got))
		}
		for i, e := range got {
			if !e.StartTime.Equal(day(i, 9)) {
				t.Errorf("occ %d = %v, want %v", i, e.StartTime, day(i, 9))
			}
		}
	})

	t.Run("daily interval 2", func(t *testing.T) {
		got := expand(base(day(0, 9), "FREQ=DAILY;INTERVAL=2"))
		if len(got) != 4 { // Mon, Wed, Fri, Sun
			t.Fatalf("daily/2 = %d, want 4", len(got))
		}
	})

	t.Run("weekly byday", func(t *testing.T) {
		got := expand(base(day(0, 8), "FREQ=WEEKLY;BYDAY=MO,WE,FR"))
		if len(got) != 3 {
			t.Fatalf("weekly MO,WE,FR = %d, want 3", len(got))
		}
		wantDays := []int{0, 2, 4}
		for i, e := range got {
			if !e.StartTime.Equal(day(wantDays[i], 8)) {
				t.Errorf("occ %d = %v, want %v", i, e.StartTime, day(wantDays[i], 8))
			}
		}
	})

	t.Run("weekly default uses dtstart weekday", func(t *testing.T) {
		got := expand(base(day(1, 10), "FREQ=WEEKLY")) // Tuesday
		if len(got) != 1 || !got[0].StartTime.Equal(day(1, 10)) {
			t.Fatalf("weekly default = %v, want single Tue", got)
		}
	})

	t.Run("count includes pre-window occurrences", func(t *testing.T) {
		// start 3 days before window, daily, COUNT=5 -> Fri,Sat,Sun,Mon,Tue;
		// only Mon(15) and Tue(16) land in the window.
		got := expand(base(day(-3, 9), "FREQ=DAILY;COUNT=5"))
		if len(got) != 2 {
			t.Fatalf("count=5 in-window = %d, want 2", len(got))
		}
	})

	t.Run("until bounds occurrences", func(t *testing.T) {
		got := expand(base(day(0, 9), "FREQ=DAILY;UNTIL=20260616T235959Z"))
		if len(got) != 2 { // Mon15, Tue16
			t.Fatalf("until = %d, want 2", len(got))
		}
	})

	t.Run("until as bare date is inclusive of that day", func(t *testing.T) {
		got := expand(base(day(0, 9), "FREQ=DAILY;UNTIL=20260616"))
		if len(got) != 2 { // Mon15, Tue16 (whole 16th included)
			t.Fatalf("date-form until = %d, want 2", len(got))
		}
	})

	t.Run("exdate excludes a day", func(t *testing.T) {
		got := expand(base(day(0, 9), "FREQ=DAILY", day(1, 9))) // exclude Tue
		if len(got) != 6 {
			t.Fatalf("exdate = %d, want 6", len(got))
		}
		for _, e := range got {
			if e.StartTime.Equal(day(1, 9)) {
				t.Error("excluded date present")
			}
		}
	})

	t.Run("all-day recurrence preserved", func(t *testing.T) {
		e := base(day(0, 0), "FREQ=WEEKLY;BYDAY=MO")
		e.AllDay = true
		got := expand(e)
		if len(got) != 1 || !got[0].AllDay {
			t.Fatalf("all-day weekly = %v (allday kept=%v)", len(got), len(got) == 1 && got[0].AllDay)
		}
	})

	t.Run("unsupported rule falls back to base", func(t *testing.T) {
		got := expand(base(day(0, 9), "FREQ=HOURLY"))
		if len(got) != 1 {
			t.Fatalf("unsupported = %d, want 1 (fallback)", len(got))
		}
	})
}

func TestExpandRecurringShiftsTheEndTime(t *testing.T) {
	loc := time.UTC
	base := Event{
		Summary:   "Weekly sync",
		StartTime: time.Date(2026, 6, 1, 10, 0, 0, 0, loc),
		EndTime:   time.Date(2026, 6, 1, 11, 30, 0, 0, loc),
		rrule:     "FREQ=WEEKLY;BYDAY=MO",
	}
	winStart := time.Date(2026, 8, 3, 0, 0, 0, 0, loc)
	got := expandRecurring(base, winStart, winStart.AddDate(0, 0, 7))
	if len(got) == 0 {
		t.Fatal("no occurrences produced")
	}
	for _, e := range got {
		if e.EndTime.IsZero() {
			t.Fatalf("occurrence %v lost its end time", e.StartTime)
		}
		if d := e.EndTime.Sub(e.StartTime); d != 90*time.Minute {
			t.Errorf("occurrence %v has duration %v, want 90m", e.StartTime, d)
		}
		if !e.EndTime.After(winStart) {
			t.Errorf("occurrence %v ends at %v, before the window even opens", e.StartTime, e.EndTime)
		}
	}
}

// "Now/active: blue wash; one event only." That needs a real end time, not the
// assumption that everything lasts an hour.
func TestParseICSReadsDurations(t *testing.T) {
	ics := `BEGIN:VCALENDAR
BEGIN:VEVENT
DTSTART:20260809T100000Z
DTEND:20260809T103000Z
SUMMARY:Short standup
END:VEVENT
BEGIN:VEVENT
DTSTART:20260809T140000Z
DURATION:PT2H30M
SUMMARY:Long workshop
END:VEVENT
BEGIN:VEVENT
DTSTART:20260809T180000Z
SUMMARY:No end given
END:VEVENT
END:VCALENDAR`

	events, err := Parse(strings.NewReader(ics), time.UTC, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("parsed %d events, want 3", len(events))
	}
	if got := events[0].EndTime.Sub(events[0].StartTime); got != 30*time.Minute {
		t.Errorf("DTEND duration = %v, want 30m", got)
	}
	if got := events[1].EndTime.Sub(events[1].StartTime); got != 150*time.Minute {
		t.Errorf("DURATION = %v, want 2h30m", got)
	}
	if !events[2].EndTime.IsZero() {
		t.Errorf("missing end = %v, want zero so the caller can apply its own default", events[2].EndTime)
	}
}

func TestParseICSDuration(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"PT1H", time.Hour, true},
		{"PT30M", 30 * time.Minute, true},
		{"PT2H30M", 150 * time.Minute, true},
		{"P1D", 24 * time.Hour, true},
		{"P1DT2H", 26 * time.Hour, true},
		{"PT45S", 45 * time.Second, true},
		{"", 0, false},
		{"garbage", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseICSDuration(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseICSDuration(%q) = %v, %v; want %v, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestExpandRecurringRuleVariants(t *testing.T) {
	loc := helsinkiLoc
	at := func(y int, m time.Month, d, h int) time.Time { return time.Date(y, m, d, h, 0, 0, 0, loc) }
	cases := []struct {
		name     string
		start    time.Time
		rule     string
		ex       []time.Time
		winStart time.Time
		days     int
		want     []time.Time
	}{
		{"monthly 2TU in week of 12 Oct", at(2026, 9, 8, 18), "FREQ=MONTHLY;BYDAY=2TU", nil,
			at(2026, 10, 12, 0), 7, []time.Time{at(2026, 10, 13, 18)}},
		{"monthly 2TU not on the 8th", at(2026, 9, 8, 18), "FREQ=MONTHLY;BYDAY=2TU", nil,
			at(2026, 10, 5, 0), 7, nil},
		{"monthly -1FR", at(2026, 1, 30, 10), "FREQ=MONTHLY;BYDAY=-1FR", nil,
			at(2026, 10, 26, 0), 7, []time.Time{at(2026, 10, 30, 10)}},
		{"monthly plain MO is every Monday", at(2026, 9, 7, 9), "FREQ=MONTHLY;BYDAY=MO", nil,
			at(2026, 10, 1, 0), 30, []time.Time{at(2026, 10, 5, 9), at(2026, 10, 12, 9), at(2026, 10, 19, 9), at(2026, 10, 26, 9)}},
		{"monthly bymonthday -1", at(2026, 1, 31, 8), "FREQ=MONTHLY;BYMONTHDAY=-1", nil,
			at(2026, 9, 26, 0), 7, []time.Time{at(2026, 9, 30, 8)}},
		{"monthly bymonthday 1,15", at(2026, 1, 1, 8), "FREQ=MONTHLY;BYMONTHDAY=1,15", nil,
			at(2026, 10, 1, 0), 20, []time.Time{at(2026, 10, 1, 8), at(2026, 10, 15, 8)}},
		{"daily byday weekdays", at(2026, 10, 5, 7), "FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR", nil,
			at(2026, 10, 10, 0), 7, []time.Time{at(2026, 10, 12, 7), at(2026, 10, 13, 7), at(2026, 10, 14, 7), at(2026, 10, 15, 7), at(2026, 10, 16, 7)}},
		{"monthly 2TU count exhausted", at(2026, 9, 8, 18), "FREQ=MONTHLY;BYDAY=2TU;COUNT=2", nil,
			at(2026, 11, 9, 0), 7, nil},
		{"monthly 2TU count reaches Oct", at(2026, 9, 8, 18), "FREQ=MONTHLY;BYDAY=2TU;COUNT=2", nil,
			at(2026, 10, 12, 0), 7, []time.Time{at(2026, 10, 13, 18)}},
		{"monthly 2TU until", at(2026, 9, 8, 18), "FREQ=MONTHLY;BYDAY=2TU;UNTIL=20261001T000000Z", nil,
			at(2026, 10, 12, 0), 7, nil},
		{"monthly 2TU interval 2 skips Oct", at(2026, 9, 8, 18), "FREQ=MONTHLY;BYDAY=2TU;INTERVAL=2", nil,
			at(2026, 10, 12, 0), 7, nil},
		{"monthly 2TU interval 2 hits Nov", at(2026, 9, 8, 18), "FREQ=MONTHLY;BYDAY=2TU;INTERVAL=2", nil,
			at(2026, 11, 9, 0), 7, []time.Time{at(2026, 11, 10, 18)}},
		{"monthly 2TU exdate", at(2026, 9, 8, 18), "FREQ=MONTHLY;BYDAY=2TU", []time.Time{at(2026, 10, 13, 18)},
			at(2026, 10, 12, 0), 7, nil},
		{"yearly bymonth byday", at(2025, 10, 13, 12), "FREQ=YEARLY;BYMONTH=10;BYDAY=2MO", nil,
			at(2026, 10, 12, 0), 7, []time.Time{at(2026, 10, 12, 12)}},
		{"yearly bymonth bymonthday", at(2025, 3, 15, 12), "FREQ=YEARLY;BYMONTH=3,10;BYMONTHDAY=15", nil,
			at(2026, 10, 12, 0), 7, []time.Time{at(2026, 10, 15, 12)}},
		{"yearly plain", at(2020, 10, 14, 0), "FREQ=YEARLY", nil,
			at(2026, 10, 12, 0), 7, []time.Time{at(2026, 10, 14, 0)}},
		{"daily from long ago", at(2001, 1, 1, 6), "FREQ=DAILY", nil,
			at(2026, 10, 12, 0), 2, []time.Time{at(2026, 10, 12, 6), at(2026, 10, 13, 6)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := Event{Summary: "R", StartTime: tc.start, rrule: tc.rule, exDates: tc.ex}
			got := expandRecurring(base, tc.winStart, tc.winStart.AddDate(0, 0, tc.days))
			if len(got) != len(tc.want) {
				t.Fatalf("got %d occurrences %v, want %v", len(got), starts(got), tc.want)
			}
			for i := range got {
				if !got[i].StartTime.Equal(tc.want[i]) {
					t.Errorf("occ %d = %v, want %v", i, got[i].StartTime, tc.want[i])
				}
			}
		})
	}

	t.Run("unsupported BYSETPOS falls back to base", func(t *testing.T) {
		base := Event{Summary: "R", StartTime: at(2026, 9, 30, 9), rrule: "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1"}
		got := expandRecurring(base, at(2026, 10, 26, 0), at(2026, 11, 2, 0))
		if len(got) != 1 || !got[0].StartTime.Equal(base.StartTime) {
			t.Fatalf("got %v, want the single base event", starts(got))
		}
	})
}

func starts(events []Event) []time.Time {
	var out []time.Time
	for _, e := range events {
		out = append(out, e.StartTime)
	}
	return out
}

// An event that started before today but has not ended belongs in today's
// bucket, once, with its real start and end.
func TestParseDateValueTimeZones(t *testing.T) {
	hel := helsinkiLoc
	ny := mustLoc(t, "America/New_York")
	cases := []struct {
		line string
		loc  *time.Location // display loc
		want time.Time
	}{
		{"DTSTART;TZID=FLE Standard Time:20261013T180000", time.UTC, time.Date(2026, 10, 13, 18, 0, 0, 0, hel)},
		{`DTSTART;TZID="Europe/Helsinki":20261013T180000`, time.UTC, time.Date(2026, 10, 13, 18, 0, 0, 0, hel)},
		{"DTSTART;TZID=/Europe/Helsinki:20261013T180000", time.UTC, time.Date(2026, 10, 13, 18, 0, 0, 0, hel)},
		{`DTSTART;TZID="(UTC+02:00) Helsinki, Kyiv, Riga, Sofia, Tallinn, Vilnius":20261013T180000`, time.UTC, time.Date(2026, 10, 13, 18, 0, 0, 0, hel)},
		{"DTSTART;TZID=Eastern Standard Time:20261013T180000", time.UTC, time.Date(2026, 10, 13, 18, 0, 0, 0, ny)},
		{"DTSTART;TZID=Mars/Olympus:20261013T180000", ny, time.Date(2026, 10, 13, 18, 0, 0, 0, ny)},
		{"DTSTART:20261013T180000", ny, time.Date(2026, 10, 13, 18, 0, 0, 0, ny)},
		{"DTSTART:20261013T180000Z", ny, time.Date(2026, 10, 13, 18, 0, 0, 0, time.UTC)},
		{"DTSTART;VALUE=DATE:20261013", ny, time.Date(2026, 10, 13, 0, 0, 0, 0, ny)},
	}
	for _, tc := range cases {
		got, _, err := parseICSDateTime(tc.line, tc.loc)
		if err != nil {
			t.Errorf("%s: %v", tc.line, err)
			continue
		}
		if !got.Equal(tc.want) {
			t.Errorf("%s = %v, want %v", tc.line, got, tc.want)
		}
	}
}

// Every Windows zone in the table must resolve with the embedded tzdata.
func TestWindowsZonesLoad(t *testing.T) {
	for win, iana := range windowsZones {
		if _, err := time.LoadLocation(iana); err != nil {
			t.Errorf("%s -> %s: %v", win, iana, err)
		}
	}
	for _, z := range windowsDisplayZones {
		if _, err := time.LoadLocation(z.iana); err != nil {
			t.Errorf("%s -> %s: %v", z.city, z.iana, err)
		}
	}
	for _, name := range []string{"FLE Standard Time", "GTB Standard Time", "W. Europe Standard Time",
		"Central European Standard Time", "Romance Standard Time", "GMT Standard Time",
		"E. Europe Standard Time", "Russian Standard Time", "Eastern Standard Time",
		"Central Standard Time", "Mountain Standard Time", "Pacific Standard Time", "UTC"} {
		if _, ok := windowsZones[name]; !ok {
			t.Errorf("missing Windows zone %q", name)
		}
	}
}

// An all-day event must land on its own date even west of UTC.
func TestAllDayLandsOnItsDateWestOfUTC(t *testing.T) {
	ny := mustLoc(t, "America/New_York")
	ics := "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20261013\r\nSUMMARY:Birthday\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	events, err := Parse(strings.NewReader(ics), ny, nil)
	if err != nil {
		t.Fatal(err)
	}
	tue := Expand(events, time.Date(2026, 10, 13, 0, 0, 0, 0, ny), time.Date(2026, 10, 14, 0, 0, 0, 0, ny))
	mon := Expand(events, time.Date(2026, 10, 12, 0, 0, 0, 0, ny), time.Date(2026, 10, 13, 0, 0, 0, 0, ny))
	if len(tue) != 1 || len(mon) != 0 {
		t.Fatalf("Tue 13 Oct has %d events, Mon %d; want the birthday on Tuesday only", len(tue), len(mon))
	}
}

func TestParseICSOverridesAndCancellations(t *testing.T) {
	loc := helsinkiLoc
	ics := "BEGIN:VCALENDAR\r\n" +
		// Override listed before its master: order must not matter.
		"BEGIN:VEVENT\r\nUID:abc@x\r\nRECURRENCE-ID;TZID=Europe/Helsinki:20261013T180000\r\n" +
		"DTSTART;TZID=Europe/Helsinki:20261014T190000\r\nDTEND;TZID=Europe/Helsinki:20261014T200000\r\nSUMMARY:Moved\r\nEND:VEVENT\r\n" +
		"BEGIN:VEVENT\r\nUID:abc@x\r\nDTSTART;TZID=Europe/Helsinki:20260901T180000\r\nDTEND;TZID=Europe/Helsinki:20260901T190000\r\n" +
		"RRULE:FREQ=WEEKLY;BYDAY=TU\r\nSUMMARY:Choir\r\nEND:VEVENT\r\n" +
		"BEGIN:VEVENT\r\nUID:abc@x\r\nRECURRENCE-ID;TZID=Europe/Helsinki:20261020T180000\r\nSTATUS:CANCELLED\r\n" +
		"DTSTART;TZID=Europe/Helsinki:20261020T180000\r\nSUMMARY:Choir\r\nEND:VEVENT\r\n" +
		"BEGIN:VEVENT\r\nUID:gone@x\r\nSTATUS:CANCELLED\r\nDTSTART;TZID=Europe/Helsinki:20261015T100000\r\nSUMMARY:Called off\r\nEND:VEVENT\r\n" +
		"BEGIN:VEVENT\r\nUID:other@x\r\nRECURRENCE-ID;TZID=Europe/Helsinki:20261013T180000\r\n" +
		"DTSTART;TZID=Europe/Helsinki:20261016T090000\r\nSUMMARY:Unrelated\r\nEND:VEVENT\r\n" +
		"END:VCALENDAR\r\n"
	events, err := Parse(strings.NewReader(ics), loc, nil)
	if err != nil {
		t.Fatal(err)
	}
	week := func(y int, m time.Month, d int) []Event {
		from := time.Date(y, m, d, 0, 0, 0, 0, loc)
		got := Expand(events, from, from.AddDate(0, 0, 7))
		sort.Slice(got, func(i, j int) bool { return got[i].StartTime.Before(got[j].StartTime) })
		return got
	}
	got := week(2026, 10, 12)
	if len(got) != 2 || got[0].Summary != "Moved" || !got[0].StartTime.Equal(time.Date(2026, 10, 14, 19, 0, 0, 0, loc)) ||
		got[1].Summary != "Unrelated" || !got[1].StartTime.Equal(time.Date(2026, 10, 16, 9, 0, 0, 0, loc)) {
		t.Errorf("week of 12 Oct = %+v", got)
	}
	if got := week(2026, 10, 19); len(got) != 0 {
		t.Errorf("week of 19 Oct = %+v, want the cancelled Tuesday gone", got)
	}
	got = week(2026, 10, 26)
	if len(got) != 1 || got[0].Summary != "Choir" || !got[0].RecurrenceID.Equal(got[0].StartTime) {
		t.Errorf("week of 26 Oct = %+v, want the regular Choir with its recurrence id", got)
	}
}
func TestParseICSLongLine(t *testing.T) {
	ics := "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20261013T100000Z\r\n" +
		"DESCRIPTION:" + strings.Repeat("x", 300*1024) + "\r\n" +
		"SUMMARY:Long\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	events, err := Parse(strings.NewReader(ics), time.UTC, nil)
	if err != nil || len(events) != 1 {
		t.Fatalf("parse: err=%v events=%d, want 1", err, len(events))
	}
}

func TestParseICSSummaryUnescape(t *testing.T) {
	ics := "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20261013T100000Z\r\n" +
		`SUMMARY:Copy C:\\new\, then\; done\nbye` + "\r\n" +
		"BEGIN:VALARM\r\nACTION:EMAIL\r\nSUMMARY:Alarm text\r\nEND:VALARM\r\n" +
		"END:VEVENT\r\nEND:VCALENDAR\r\n"
	events, err := Parse(strings.NewReader(ics), time.UTC, nil)
	if err != nil || len(events) != 1 {
		t.Fatalf("parse: err=%v events=%d", err, len(events))
	}
	if want := `Copy C:\new, then; done bye`; events[0].Summary != want {
		t.Fatalf("summary = %q, want %q", events[0].Summary, want)
	}
}
func mustLoc(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// Google sends X-WR-CALNAME (often an email address); per-person colours key
// off the configured name, so the feed must not override it.

func TestParseReadsAttentionFields(t *testing.T) {
	ics := "BEGIN:VCALENDAR\r\n" +
		"BEGIN:VEVENT\r\nUID:inv@x\r\nDTSTART:20261030T090000Z\r\nDTEND:20261030T100000Z\r\nSUMMARY:Planning\r\n" +
		"ORGANIZER;CN=\"Casey R\":mailto:casey@example.com\r\n" +
		"ATTENDEE;PARTSTAT=NEEDS-ACTION;CN=Me:MAILTO:Me@Example.org\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:other@example.com\r\n" +
		"SEQUENCE:3\r\nLAST-MODIFIED:20261027T100000Z\r\nEND:VEVENT\r\n" +
		"BEGIN:VEVENT\r\nUID:mine@x\r\nDTSTART:20261030T110000Z\r\nTRANSP:TRANSPARENT\r\n" +
		"ORGANIZER:mailto:me@example.org\r\nEND:VEVENT\r\n" +
		"END:VCALENDAR\r\n"
	events, err := Parse(strings.NewReader(ics), time.UTC, []string{"me@example.org"})
	if err != nil || len(events) != 2 {
		t.Fatalf("%v %v", events, err)
	}
	inv, mine := events[0], events[1]
	if inv.UID != "inv@x" || inv.MyStatus != "NEEDS-ACTION" || inv.Organizer != "Casey R" || inv.OrganizerMe || inv.Sequence != 3 ||
		!inv.LastModified.Equal(time.Date(2026, 10, 27, 10, 0, 0, 0, time.UTC)) || inv.Transparent {
		t.Errorf("invite %+v", inv)
	}
	if !mine.OrganizerMe || !mine.Transparent || mine.Summary != "(no title)" || mine.MyStatus != "" {
		t.Errorf("own event %+v", mine)
	}
}

func TestComplete(t *testing.T) {
	ok := "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n\r\n"
	if !Complete([]byte(ok)) {
		t.Error("complete calendar refused")
	}
	for _, bad := range []string{
		"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDESCRIPTION:END:VCALENDAR\r\nEND:VEVENT\r\n",
		"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDESCRIPTION:x\r\n END:VCALENDAR\r\n",
		"<html>error</html>",
	} {
		if Complete([]byte(bad)) {
			t.Errorf("truncated accepted: %q", bad)
		}
	}
}
