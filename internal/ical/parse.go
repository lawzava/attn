// Package ical parses iCalendar data (RFC 5545) from ICS feeds and CalDAV,
// and expands recurring events over a window.
package ical

import (
	"bufio"
	"io"
	"strconv"
	"strings"
	"time"
)

const maxICSLine = 1 << 20

// Event is one event, or one occurrence after Expand.
type Event struct {
	UID          string
	RecurrenceID time.Time // the occurrence's original start; zero for a one-off
	Summary      string
	StartTime    time.Time
	EndTime      time.Time // zero when the feed gave neither DTEND nor DURATION
	AllDay       bool
	Transparent  bool   // TRANSP:TRANSPARENT, shown as free
	MyStatus     string // the owner's PARTSTAT (NEEDS-ACTION, ACCEPTED, DECLINED, TENTATIVE) or ""
	OrganizerMe  bool   // the owner organizes it
	Organizer    string // organizer's name, else address
	Sequence     int
	LastModified time.Time

	rrule      string      // raw RRULE value ("" if not recurring)
	exDates    []time.Time // EXDATE instants to skip when expanding
	overridden []time.Time // original starts replaced or cancelled by RECURRENCE-ID instances
}

// occupiedEnd is when an event stops occupying the calendar. Without an end,
// an all-day event covers its one day (RFC 5545) and a timed one is an instant.
func occupiedEnd(e Event) time.Time {
	switch {
	case !e.EndTime.IsZero():
		return e.EndTime
	case e.AllDay:
		return e.StartTime.AddDate(0, 0, 1)
	default:
		return e.StartTime
	}
}

// End is when the event stops occupying the calendar.
func (e Event) End() time.Time { return occupiedEnd(e) }

// Expand returns every event and occurrence overlapping [winStart, winEnd).
// Each occurrence of a series carries its original start as RecurrenceID.
func Expand(events []Event, winStart, winEnd time.Time) []Event {
	var out []Event
	for _, e := range events {
		if e.rrule == "" {
			if e.StartTime.Before(winEnd) && occupiedEnd(e).After(winStart) {
				out = append(out, e)
			}
			continue
		}
		for _, o := range expandRecurring(e, winStart, winEnd) {
			o.RecurrenceID = o.StartTime
			out = append(out, o)
		}
	}
	return out
}

func mailto(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 7 && strings.EqualFold(v[:7], "mailto:") {
		v = v[7:]
	}
	return strings.ToLower(v)
}

// Parse reads VEVENTs. owners are the owner's addresses, used to find their
// own attendee status and whether they organize an event. Cancelled events
// and cancelled occurrences are dropped.
func Parse(r io.Reader, loc *time.Location, owners []string) ([]Event, error) {
	own := map[string]bool{}
	for _, o := range owners {
		own[mailto(o)] = true
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxICSLine)
	var lines []string
	var current strings.Builder
	for scanner.Scan() {
		raw := scanner.Text()
		if strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t") {
			current.WriteString(raw[1:])
			continue
		}
		if current.Len() > 0 {
			lines = append(lines, current.String())
		}
		current.Reset()
		current.WriteString(raw)
	}
	if current.Len() > 0 {
		lines = append(lines, current.String())
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	var events []Event
	// overrides maps UID -> original starts that a RECURRENCE-ID instance
	// replaced or cancelled. Collected first so feed order does not matter.
	overrides := map[string][]time.Time{}
	var inEvent bool
	nested := 0 // depth inside the VEVENT (VALARM); those properties are not the event's
	var dtstart, dtend, duration, recurrenceID, status string
	var ev Event

	for _, line := range lines {
		line = strings.TrimSpace(line)
		name, params, value := splitProperty(line)
		switch {
		case name == "BEGIN" && strings.EqualFold(value, "VEVENT"):
			inEvent, nested = true, 0
			dtstart, dtend, duration, recurrenceID, status = "", "", "", "", ""
			ev = Event{}
		case !inEvent:
		case name == "BEGIN":
			nested++
		case name == "END" && nested > 0:
			nested--
		case name == "END" && strings.EqualFold(value, "VEVENT"):
			inEvent = false
			if recurrenceID != "" {
				if rid, _, err := parseICSDateTime(recurrenceID, loc); err == nil {
					overrides[ev.UID] = append(overrides[ev.UID], rid)
					ev.RecurrenceID = rid
				}
			}
			if status == "CANCELLED" || dtstart == "" {
				continue
			}
			start, allDay, err := parseICSDateTime(dtstart, loc)
			if err != nil {
				continue
			}
			ev.StartTime, ev.AllDay = start, allDay
			if dtend != "" {
				if end, _, err := parseICSDateTime(dtend, loc); err == nil {
					ev.EndTime = end
				}
			}
			if ev.EndTime.IsZero() && duration != "" {
				if d, ok := parseICSDuration(duration); ok {
					ev.EndTime = start.Add(d)
				}
			}
			if ev.Summary == "" {
				ev.Summary = "(no title)"
			}
			events = append(events, ev)
		case nested > 0:
		case name == "DTSTART":
			dtstart = line
		case name == "DTEND":
			dtend = line
		case name == "RECURRENCE-ID":
			recurrenceID = line
		case name == "DURATION":
			duration = strings.TrimSpace(value)
		case name == "RRULE":
			ev.rrule = strings.TrimSpace(value)
		case name == "EXDATE":
			for _, v := range strings.Split(value, ",") {
				if t, _, err := parseDateValue(params, v, loc); err == nil {
					ev.exDates = append(ev.exDates, t)
				}
			}
		case name == "UID":
			ev.UID = strings.TrimSpace(value)
		case name == "STATUS":
			status = strings.ToUpper(strings.TrimSpace(value))
		case name == "SUMMARY":
			ev.Summary = unescapeText(value)
		case name == "TRANSP":
			ev.Transparent = strings.EqualFold(strings.TrimSpace(value), "TRANSPARENT")
		case name == "SEQUENCE":
			ev.Sequence, _ = strconv.Atoi(strings.TrimSpace(value))
		case name == "LAST-MODIFIED":
			ev.LastModified, _, _ = parseDateValue(params, value, time.UTC)
		case name == "ORGANIZER":
			ev.OrganizerMe = own[mailto(value)]
			if cn := paramValue(params, "CN"); cn != "" {
				ev.Organizer = strings.Trim(cn, `"`)
			} else {
				ev.Organizer = mailto(value)
			}
		case name == "ATTENDEE":
			if own[mailto(value)] {
				ev.MyStatus = strings.ToUpper(paramValue(params, "PARTSTAT"))
				if ev.MyStatus == "" {
					ev.MyStatus = "NEEDS-ACTION" // RFC 5545 default
				}
			}
		}
	}
	for i := range events {
		// A master skips the occurrences its instances replaced or cancelled.
		if events[i].rrule != "" {
			events[i].overridden = overrides[events[i].UID]
		}
	}
	return events, nil
}

// Complete reports whether data ends with the calendar's own END:VCALENDAR
// line, i.e. was not cut off. A folded continuation or a property value that
// merely contains the text does not count.
func Complete(data []byte) bool {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := lines[i]
		if strings.TrimSpace(l) == "" {
			continue
		}
		return strings.EqualFold(strings.TrimRight(l, " \t\r"), "END:VCALENDAR")
	}
	return false
}
