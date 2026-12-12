// Recurrence expansion, content-line parsing and time zones.

package ical

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// splitProperty splits a content line into its upper-cased name, raw
// parameters and value. The name/value colon is the first one outside double
// quotes, since quoted TZIDs like "(UTC+02:00) Helsinki" contain colons.
func splitProperty(line string) (name, params, value string) {
	head := line
	inQuote := false
	for i := 0; i < len(line); i++ {
		if line[i] == '"' {
			inQuote = !inQuote
		} else if line[i] == ':' && !inQuote {
			head, value = line[:i], line[i+1:]
			break
		}
	}
	name = head
	if i := strings.IndexByte(head, ';'); i != -1 {
		name, params = head[:i], head[i+1:]
	}
	return strings.ToUpper(strings.TrimSpace(name)), params, value
}

// paramValue returns a property parameter's value, unquoted ("" if absent).
func paramValue(params, key string) string {
	for _, p := range strings.Split(params, ";") {
		kv := strings.SplitN(p, "=", 2)
		if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), key) {
			return strings.Trim(strings.TrimSpace(kv[1]), `"`)
		}
	}
	return ""
}

// unescapeText decodes RFC 5545 TEXT escapes in a single pass, so an escaped
// backslash followed by "n" stays a backslash and an "n", not a line break.
func unescapeText(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n', 'N':
			b.WriteByte(' ')
		default: // \\ \, \; (and anything unknown) keep the escaped character
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// parseICSDateTime parses an ICS datetime property line (HEADER:VALUE).
// Floating and all-day values are read in loc.
func parseICSDateTime(line string, loc *time.Location) (time.Time, bool, error) {
	if !strings.Contains(line, ":") {
		return time.Time{}, false, fmt.Errorf("invalid DTSTART format")
	}
	_, params, value := splitProperty(line)
	return parseDateValue(params, value, loc)
}

// parseICSDuration parses an RFC 5545 duration ("PT1H30M", "P1DT2H"). Weeks and
// the sign prefix are out of scope: calendar feeds use them for alarms, not for
// event lengths.
func parseICSDuration(s string) (time.Duration, bool) {
	if !strings.HasPrefix(s, "P") {
		return 0, false
	}
	var total time.Duration
	var num strings.Builder
	inTime := false
	matched := false

	for _, r := range s[1:] {
		if r == 'T' {
			inTime = true
			continue
		}
		if r >= '0' && r <= '9' {
			num.WriteRune(r)
			continue
		}
		if num.Len() == 0 {
			return 0, false
		}
		n, err := strconv.Atoi(num.String())
		if err != nil {
			return 0, false
		}
		num.Reset()

		switch {
		case r == 'D':
			total += time.Duration(n) * 24 * time.Hour
		case r == 'H' && inTime:
			total += time.Duration(n) * time.Hour
		case r == 'M' && inTime:
			total += time.Duration(n) * time.Minute
		case r == 'S' && inTime:
			total += time.Duration(n) * time.Second
		default:
			return 0, false
		}
		matched = true
	}
	if !matched || num.Len() > 0 {
		return 0, false
	}
	return total, true
}

// parseDateValue parses a single ICS date/datetime value given its property
// parameters (which may carry TZID= or VALUE=DATE). UTC values come back in
// loc, TZID values in their own zone (so recurrences expand on its wall
// clock), floating values and all-day dates in loc. All-day dates are midnight
// in loc: UTC midnight would land on the previous day west of UTC.
func parseDateValue(params, value string, loc *time.Location) (time.Time, bool, error) {
	value = strings.TrimSpace(value)
	if len(value) == 8 {
		t, err := time.ParseInLocation("20060102", value, loc)
		return t, true, err
	}

	if strings.HasSuffix(value, "Z") {
		t, err := time.Parse("20060102T150405Z", value)
		if err != nil {
			return time.Time{}, false, fmt.Errorf("unable to parse datetime: %s", value)
		}
		return t.In(loc), false, nil
	}

	zone := loc
	if tz := paramValue(params, "TZID"); tz != "" {
		zone = resolveTZID(tz, loc)
	}
	t, err := time.ParseInLocation("20060102T150405", value, zone)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("unable to parse datetime: %s", value)
	}
	return t, false, nil
}

// windowsZones maps the Windows zone names Outlook/Exchange feeds use as TZID
// to IANA names. Only the common ones; anything else falls back to the display zone.
var windowsZones = map[string]string{
	"FLE Standard Time":              "Europe/Kiev",
	"GTB Standard Time":              "Europe/Bucharest",
	"E. Europe Standard Time":        "Europe/Chisinau",
	"W. Europe Standard Time":        "Europe/Berlin",
	"Central European Standard Time": "Europe/Warsaw",
	"Central Europe Standard Time":   "Europe/Budapest",
	"Romance Standard Time":          "Europe/Paris",
	"GMT Standard Time":              "Europe/London",
	"Greenwich Standard Time":        "Atlantic/Reykjavik",
	"Russian Standard Time":          "Europe/Moscow",
	"Kaliningrad Standard Time":      "Europe/Kaliningrad",
	"Turkey Standard Time":           "Europe/Istanbul",
	"Eastern Standard Time":          "America/New_York",
	"Central Standard Time":          "America/Chicago",
	"Mountain Standard Time":         "America/Denver",
	"Pacific Standard Time":          "America/Los_Angeles",
	"UTC":                            "UTC",
}

// windowsDisplayZones resolves Outlook display names such as
// "(UTC+02:00) Helsinki, Kyiv, Riga, Sofia, Tallinn, Vilnius" by a city in them.
var windowsDisplayZones = []struct{ city, iana string }{
	{"Vilnius", "Europe/Vilnius"},
	{"Helsinki", "Europe/Helsinki"},
	{"Athens", "Europe/Bucharest"},
	{"Chisinau", "Europe/Chisinau"},
	{"Amsterdam", "Europe/Berlin"},
	{"Brussels", "Europe/Paris"},
	{"Belgrade", "Europe/Budapest"},
	{"Sarajevo", "Europe/Warsaw"},
	{"Dublin", "Europe/London"},
	{"Moscow", "Europe/Moscow"},
	{"Eastern Time", "America/New_York"},
	{"Central Time", "America/Chicago"},
	{"Mountain Time", "America/Denver"},
	{"Pacific Time", "America/Los_Angeles"},
	{"Coordinated Universal Time", "UTC"},
}

// resolveTZID maps a TZID parameter to a location: IANA names, Windows names,
// Outlook "/"-prefixed paths and "(UTC+hh:mm) City" display names. Unknown
// names fall back to the display zone rather than the host's time.Local.
func resolveTZID(name string, fallback *time.Location) *time.Location {
	name = strings.TrimSpace(strings.Trim(name, `"`))
	load := func(n string) *time.Location {
		if n == "" || strings.EqualFold(n, "Local") {
			return nil
		}
		if loc, err := time.LoadLocation(n); err == nil {
			return loc
		}
		return nil
	}
	if loc := load(name); loc != nil {
		return loc
	}
	if iana, ok := windowsZones[name]; ok {
		if loc := load(iana); loc != nil {
			return loc
		}
	}
	// "/Europe/Helsinki" or "/mozilla.org/20050126_1/Europe/Helsinki": try each suffix.
	for rest := name; ; {
		i := strings.IndexByte(rest, '/')
		if i == -1 {
			break
		}
		rest = rest[i+1:]
		if loc := load(rest); loc != nil {
			return loc
		}
	}
	if strings.HasPrefix(name, "(UTC") {
		for _, z := range windowsDisplayZones {
			if strings.Contains(name, z.city) {
				if loc := load(z.iana); loc != nil {
					return loc
				}
			}
		}
	}
	return fallback
}

// weekdayNum is one BYDAY entry: a weekday with an optional ordinal
// (2TU = second Tuesday, -1FR = last Friday, 0 = every such weekday).
type weekdayNum struct {
	ord int
	wd  time.Weekday
}

// rrule is the supported subset of an iCalendar RRULE.
type rrule struct {
	freq       string       // DAILY, WEEKLY, MONTHLY, YEARLY
	interval   int          // >= 1
	count      int          // 0 = unset
	until      time.Time    // zero = unset
	byday      []weekdayNum // empty => not constrained
	bymonthday []int        // 1..31 or -31..-1
	bymonth    []time.Month
}

// parseRRule parses an RRULE value (e.g. "FREQ=WEEKLY;BYDAY=MO,WE;INTERVAL=2").
// loc reads a floating UNTIL. ok is false when FREQ is missing or the rule
// uses a part this expander does not implement, so the caller falls back to
// the single base event instead of inventing wrong occurrences.
func parseRRule(s string, loc *time.Location) (rrule, bool) {
	r := rrule{interval: 1}
	for _, part := range strings.Split(s, ";") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(kv[0]))
		val := strings.TrimSpace(kv[1])
		switch key {
		case "FREQ":
			r.freq = strings.ToUpper(val)
		case "INTERVAL":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				r.interval = n
			}
		case "COUNT":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				r.count = n
			}
		case "UNTIL":
			// UNTIL may be a full datetime (usually UTC "Z") or, when DTSTART is
			// a DATE, a bare date. Treat a date as inclusive of that whole day.
			if len(val) == 8 {
				if t, _, err := parseDateValue("", val, loc); err == nil {
					r.until = t.AddDate(0, 0, 1).Add(-time.Second)
				}
			} else if t, _, err := parseDateValue("", val, loc); err == nil {
				r.until = t
			}
		case "BYDAY":
			for _, d := range strings.Split(val, ",") {
				wn, ok := parseWeekdayNum(d)
				if !ok {
					return r, false
				}
				r.byday = append(r.byday, wn)
			}
		case "BYMONTHDAY":
			for _, d := range strings.Split(val, ",") {
				n, err := strconv.Atoi(strings.TrimSpace(d))
				if err != nil || n == 0 || n < -31 || n > 31 {
					return r, false
				}
				r.bymonthday = append(r.bymonthday, n)
			}
		case "BYMONTH":
			for _, m := range strings.Split(val, ",") {
				n, err := strconv.Atoi(strings.TrimSpace(m))
				if err != nil || n < 1 || n > 12 {
					return r, false
				}
				r.bymonth = append(r.bymonth, time.Month(n))
			}
		case "WKST":
			// Only shifts WEEKLY;INTERVAL>1 week boundaries; Monday is assumed.
		case "BYSETPOS", "BYYEARDAY", "BYWEEKNO", "BYHOUR", "BYMINUTE", "BYSECOND":
			return r, false
		}
	}

	hasOrdinal := false
	for _, d := range r.byday {
		if d.ord != 0 {
			hasOrdinal = true
		}
	}
	switch r.freq {
	case "DAILY":
		return r, !hasOrdinal
	case "WEEKLY":
		return r, !hasOrdinal && len(r.bymonthday) == 0
	case "MONTHLY":
		return r, true
	case "YEARLY":
		// BYDAY/BYMONTHDAY without BYMONTH mean "within the whole year"; not supported.
		return r, len(r.bymonth) > 0 || (len(r.byday) == 0 && len(r.bymonthday) == 0)
	}
	return r, false
}

// parseWeekdayNum parses a BYDAY token with an optional ordinal ("MO", "2TU", "-1FR").
func parseWeekdayNum(tok string) (weekdayNum, bool) {
	tok = strings.ToUpper(strings.TrimSpace(tok))
	if len(tok) < 2 {
		return weekdayNum{}, false
	}
	wd, ok := parseWeekday(tok[len(tok)-2:])
	if !ok {
		return weekdayNum{}, false
	}
	wn := weekdayNum{wd: wd}
	if prefix := tok[:len(tok)-2]; prefix != "" {
		n, err := strconv.Atoi(prefix)
		if err != nil || n == 0 || n < -5 || n > 5 {
			return weekdayNum{}, false
		}
		wn.ord = n
	}
	return wn, true
}

// parseWeekday maps a two-letter weekday code to a weekday.
func parseWeekday(tok string) (time.Weekday, bool) {
	switch tok {
	case "MO":
		return time.Monday, true
	case "TU":
		return time.Tuesday, true
	case "WE":
		return time.Wednesday, true
	case "TH":
		return time.Thursday, true
	case "FR":
		return time.Friday, true
	case "SA":
		return time.Saturday, true
	case "SU":
		return time.Sunday, true
	}
	return 0, false
}

// mondayOf returns 00:00 on the Monday of t's week, in t's location.
func mondayOf(t time.Time) time.Time {
	y, m, d := t.Date()
	day := time.Date(y, m, d, 0, 0, 0, 0, t.Location())
	offset := (int(day.Weekday()) + 6) % 7 // Mon=0 ... Sun=6
	return day.AddDate(0, 0, -offset)
}

// daysIn returns the number of days in d's month.
func daysIn(d time.Time) int {
	return time.Date(d.Year(), d.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// matches reports whether day d satisfies the rule's BYMONTH, BYMONTHDAY and
// BYDAY constraints. BYDAY ordinals count within d's month.
func (r rrule) matches(d time.Time) bool {
	if len(r.bymonth) > 0 {
		ok := false
		for _, m := range r.bymonth {
			ok = ok || d.Month() == m
		}
		if !ok {
			return false
		}
	}
	n := daysIn(d)
	if len(r.bymonthday) > 0 {
		ok := false
		for _, md := range r.bymonthday {
			ok = ok || d.Day() == md || (md < 0 && d.Day() == n+md+1)
		}
		if !ok {
			return false
		}
	}
	if len(r.byday) > 0 {
		ok := false
		for _, wn := range r.byday {
			if d.Weekday() != wn.wd {
				continue
			}
			switch {
			case wn.ord == 0:
				ok = true
			case wn.ord > 0:
				ok = ok || (d.Day()-1)/7+1 == wn.ord
			default:
				ok = ok || (n-d.Day())/7+1 == -wn.ord
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// expandRecurring expands a recurring master event into the concrete
// occurrences overlapping [winStart, winEnd), including one that started
// before the window and is still running. Supports FREQ DAILY/WEEKLY/MONTHLY/
// YEARLY with INTERVAL, COUNT, UNTIL, BYDAY (ordinals in MONTHLY/YEARLY),
// BYMONTHDAY, BYMONTH, EXDATE and RECURRENCE-ID overrides. Occurrences follow
// the wall clock of DTSTART's zone. Unsupported rules fall back to the single
// base event.
func expandRecurring(base Event, winStart, winEnd time.Time) []Event {
	loc := base.StartTime.Location()
	r, ok := parseRRule(base.rrule, loc)
	if !ok {
		return []Event{base}
	}
	start := base.StartTime
	hh, mm, ss := start.Clock()
	at := func(d time.Time) time.Time {
		return time.Date(d.Year(), d.Month(), d.Day(), hh, mm, ss, 0, loc)
	}
	sy, sm, sd := start.Date()
	startDay := time.Date(sy, sm, sd, 0, 0, 0, 0, loc)

	// The rule's implicit defaults come from DTSTART.
	switch r.freq {
	case "WEEKLY":
		if len(r.byday) == 0 {
			r.byday = []weekdayNum{{wd: start.Weekday()}}
		}
	case "MONTHLY", "YEARLY":
		if len(r.byday) == 0 && len(r.bymonthday) == 0 {
			r.bymonthday = []int{sd}
		}
		if r.freq == "YEARLY" && len(r.bymonth) == 0 {
			r.bymonth = []time.Month{sm}
		}
	}

	// occEnd keeps each occurrence's length; all-day lengths are whole days so
	// a DST change inside the span does not shift the end off midnight.
	length := base.EndTime.Sub(base.StartTime)
	lengthDays := int((length + 12*time.Hour) / (24 * time.Hour))
	occEnd := func(t time.Time) time.Time {
		switch {
		case base.EndTime.IsZero():
			return occupiedEnd(Event{StartTime: t, AllDay: base.AllDay})
		case base.AllDay:
			return t.AddDate(0, 0, lengthDays)
		default:
			return t.Add(length)
		}
	}

	// excluded matches EXDATE by calendar day in DTSTART's zone — sufficient
	// for our one-occurrence-per-day model (cancelling a specific date).
	excluded := func(t time.Time) bool {
		for _, x := range base.exDates {
			xl := x.In(loc)
			if xl.Year() == t.Year() && xl.YearDay() == t.YearDay() {
				return true
			}
		}
		for _, o := range base.overridden {
			if o.Equal(t) {
				return true
			}
		}
		return false
	}

	var out []Event
	produced := 0
	// emit accounts for COUNT/UNTIL (which include pre-window occurrences) and
	// appends only occurrences overlapping the window. Returns false to stop.
	emit := func(t time.Time) bool {
		if !r.until.IsZero() && t.After(r.until) {
			return false
		}
		if r.count > 0 && produced >= r.count {
			return false
		}
		produced++
		end := occEnd(t)
		if excluded(t) || !t.Before(winEnd) || (t.Before(winStart) && !end.After(winStart)) {
			return true
		}
		ev := base
		ev.StartTime = t
		// Each occurrence keeps the master's length, not its original end.
		if !base.EndTime.IsZero() {
			ev.EndTime = end
		}
		ev.rrule = ""
		ev.exDates = nil
		ev.overridden = nil
		out = append(out, ev)
		return true
	}

	// Without COUNT, daily and weekly periods that end long before the window
	// are skipped outright; with COUNT every earlier occurrence must be counted.
	first := 0
	if r.count == 0 {
		lead := winStart.Add(-occEnd(start).Sub(start))
		if days := int(lead.Sub(startDay).Hours()/24) - 2; days > 0 {
			switch r.freq {
			case "DAILY":
				first = days / r.interval
			case "WEEKLY":
				first = days / (7 * r.interval)
			}
		}
	}

	// periodDays returns period p's first day and the candidate days in it.
	periodDays := func(p int) (time.Time, []time.Time) {
		var from time.Time
		var n int
		switch r.freq {
		case "DAILY":
			from, n = startDay.AddDate(0, 0, p*r.interval), 1
		case "WEEKLY":
			from, n = mondayOf(startDay).AddDate(0, 0, 7*r.interval*p), 7
		case "MONTHLY":
			from = time.Date(sy, sm+time.Month(p*r.interval), 1, 0, 0, 0, 0, loc)
			n = daysIn(from)
		case "YEARLY":
			from = time.Date(sy+p*r.interval, 1, 1, 0, 0, 0, 0, loc)
			n = from.AddDate(1, 0, -1).YearDay() // 365 or 366
		}
		var days []time.Time
		for i := 0; i < n; i++ {
			if d := from.AddDate(0, 0, i); r.matches(d) {
				days = append(days, d)
			}
		}
		return from, days
	}

	const maxPeriods = 100000
	for p := first; p < first+maxPeriods; p++ {
		from, days := periodDays(p)
		if !from.Before(winEnd) {
			break
		}
		for _, d := range days {
			occ := at(d)
			if occ.Before(start) {
				continue
			}
			if !occ.Before(winEnd) || !emit(occ) {
				return out
			}
		}
	}
	return out
}
