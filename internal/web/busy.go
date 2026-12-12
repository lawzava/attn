package web

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/busy"
	"github.com/lawzava/attn/internal/clientip"
	"github.com/lawzava/attn/internal/store"
)

// busyDays is how far ahead the public free/busy page looks.
const busyDays = 14

type busyDay struct {
	Label  string
	Ranges []string // "09:00–10:30"; empty means free all day
}

// days splits blocks into local days, cutting blocks that cross midnight.
func days(blocks []busy.Block, from time.Time, loc *time.Location) []busyDay {
	start := from.In(loc)
	start = time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, loc)
	out := make([]busyDay, busyDays)
	for i := range out {
		dayStart := start.AddDate(0, 0, i)
		dayEnd := dayStart.AddDate(0, 0, 1)
		out[i].Label = dayStart.Format("Mon 2 Jan")
		for _, b := range blocks {
			s, e := b.Start.In(loc), b.End.In(loc)
			if !e.After(dayStart) || !s.Before(dayEnd) {
				continue
			}
			if s.Before(dayStart) {
				s = dayStart
			}
			end := e.Format("15:04")
			if !e.Before(dayEnd) {
				e, end = dayEnd, "24:00"
			}
			out[i].Ranges = append(out[i].Ranges, s.Format("15:04")+"–"+end)
		}
	}
	return out
}

// busyLink checks a shared link's token. It needs no session; the token in
// the path is the credential. Anything that is not a live busy token is 404,
// so the answer reveals nothing about other tokens.
func (s *Server) busyLink(w http.ResponseWriter, r *http.Request) (store.Token, bool) {
	if !s.busyLimit.Allow(clientip.Of(r), s.cfg.Now()) {
		http.Error(w, "Too many requests", http.StatusTooManyRequests)
		return store.Token{}, false
	}
	tok, err := s.st.LookupToken(r.Context(), r.PathValue("token"), s.cfg.Now())
	if err != nil || tok.Scope != store.ScopeBusy || s.cfg.Busy == nil {
		http.NotFound(w, r)
		return store.Token{}, false
	}
	return tok, true
}

// busyPage serves a shared free/busy link.
func (s *Server) busyPage(w http.ResponseWriter, r *http.Request) {
	tok, ok := s.busyLink(w, r)
	if !ok {
		return
	}
	now := s.cfg.Now()
	blocks, at, err := s.cfg.Busy(r.Context(), now, tok.Accounts)
	data := map[string]any{"Title": "Busy times", "Owner": s.cfg.OwnerName, "Zone": s.cfg.Loc.String()}
	if err != nil {
		log.Printf("busy page: calendar unavailable")
		w.WriteHeader(http.StatusServiceUnavailable)
		data["Unavailable"] = true
		s.render(w, "busy.html", data)
		return
	}
	data["Days"] = days(blocks, now, s.cfg.Loc)
	data["Updated"] = at.In(s.cfg.Loc).Format("Mon 15:04")
	s.render(w, "busy.html", data)
}

// busyFeed serves a shared link as an iCalendar feed, for calendar
// subscriptions and the Google mirror script. Each event's UID hashes its
// times, so an unchanged block keeps its id between fetches.
func (s *Server) busyFeed(w http.ResponseWriter, r *http.Request) {
	tok, ok := s.busyLink(w, r)
	if !ok {
		return
	}
	blocks, at, err := s.cfg.Busy(r.Context(), s.cfg.Now(), tok.Accounts)
	if err != nil {
		log.Printf("busy feed: calendar unavailable")
		// Never an empty calendar: a subscriber would drop every block.
		http.Error(w, "calendar unavailable", http.StatusServiceUnavailable)
		return
	}
	utc := func(t time.Time) string { return t.UTC().Format("20060102T150405Z") }
	var b strings.Builder
	for _, l := range []string{"BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//attn//busy//EN", "CALSCALE:GREGORIAN",
		"METHOD:PUBLISH", "X-WR-CALNAME:Busy", "REFRESH-INTERVAL;VALUE=DURATION:PT15M", "X-PUBLISHED-TTL:PT15M"} {
		b.WriteString(l + "\r\n")
	}
	for _, bl := range blocks {
		id := sha256.Sum256([]byte(utc(bl.Start) + "/" + utc(bl.End)))
		fmt.Fprintf(&b, "BEGIN:VEVENT\r\nUID:%s@attn\r\nDTSTAMP:%s\r\nDTSTART:%s\r\nDTEND:%s\r\n"+
			"SUMMARY:Busy\r\nTRANSP:OPAQUE\r\nCLASS:PRIVATE\r\nEND:VEVENT\r\n",
			hex.EncodeToString(id[:12]), utc(at), utc(bl.Start), utc(bl.End))
	}
	b.WriteString("END:VCALENDAR\r\n")
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, b.String())
}

type sharingView struct {
	inboxView
	Links     []store.Token
	Calendars []store.Account
	NewLink   string
	Label     string
	Days      string
}

func (s *Server) sharing(w http.ResponseWriter, r *http.Request) {
	s.renderSharing(w, r, "", nil)
}

// busyCalendars lists the accounts a link can be limited to.
func (s *Server) busyCalendars(r *http.Request) ([]store.Account, error) {
	accounts, err := s.st.Accounts(r.Context())
	if err != nil {
		return nil, err
	}
	var out []store.Account
	for _, a := range accounts {
		if a.Enabled && a.HasCreds && slices.Contains(s.cfg.BusyKinds, a.Source) {
			out = append(out, a)
		}
	}
	return out, nil
}

func (s *Server) renderSharing(w http.ResponseWriter, r *http.Request, newLink string, formErr error) {
	links, err := s.st.TokensInScope(r.Context(), store.ScopeBusy, s.cfg.Now())
	if err != nil {
		http.Error(w, "sharing unavailable", http.StatusInternalServerError)
		return
	}
	cals, err := s.busyCalendars(r)
	if err != nil {
		http.Error(w, "sharing unavailable", http.StatusInternalServerError)
		return
	}
	v := sharingView{inboxView: inboxView{Title: "Sharing", View: "sharing", Flash: r.URL.Query().Get("msg"),
		IsError: r.URL.Query().Get("err") == "1", OwnerCounts: s.cfg.OwnerCounts, HouseholdMax: s.cfg.HouseholdMax},
		Links: links, Calendars: cals, NewLink: newLink, Days: "30"}
	if formErr != nil {
		v.Flash, v.IsError = formErr.Error(), true
		v.Label, v.Days = r.PostForm.Get("label"), r.PostForm.Get("days")
	}
	s.render(w, "sharing.html", v)
}

// sharingCreate makes a free/busy link and shows it once, in this response.
func (s *Server) sharingCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		s.renderSharing(w, r, "", errors.New("could not read form; choose calendars again"))
		return
	}
	// Empty account lists on existing tokens mean all, including future
	// calendars. Never infer that consent from an omitted checkbox or scope.
	scope := r.PostForm.Get("scope")
	selected := r.PostForm["calendar"]
	if len(r.PostForm["scope"]) != 1 || !((scope == "all" && len(selected) == 0) ||
		(scope == "selected" && len(selected) > 0)) {
		s.renderSharing(w, r, "", errors.New("select specific calendars or choose all and clear the checkboxes"))
		return
	}
	label := strings.Join(strings.Fields(r.PostForm.Get("label")), " ")
	if label == "" || len([]rune(label)) > 40 {
		s.renderSharing(w, r, "", errors.New("name the link, up to 40 characters"))
		return
	}
	days, err := strconv.Atoi(r.PostForm.Get("days"))
	if err != nil || (days != 0 && days != 7 && days != 30 && days != 90) {
		s.renderSharing(w, r, "", errors.New("pick how long the link works"))
		return
	}
	cals, err := s.busyCalendars(r)
	if err != nil {
		s.renderSharing(w, r, "", errors.New("link not created"))
		return
	}
	var chosen []string
	for _, id := range selected {
		known := slices.ContainsFunc(cals, func(a store.Account) bool { return a.ID == id })
		if !known {
			s.renderSharing(w, r, "", errors.New("pick calendars from the list"))
			return
		}
		if !slices.Contains(chosen, id) {
			chosen = append(chosen, id)
		}
	}
	tok, err := s.st.CreateBusyLink(r.Context(), label, chosen, time.Duration(days)*24*time.Hour, s.cfg.Now())
	if err != nil {
		s.renderSharing(w, r, "", errors.New("link not created"))
		return
	}
	log.Printf("sharing: busy link created for %d calendars (0 = all)", len(chosen))
	s.renderSharing(w, r, s.cfg.Origin+"/busy/"+tok, nil)
}

func (s *Server) sharingRevoke(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err == nil {
		err = s.st.RevokeInScope(r.Context(), id, store.ScopeBusy)
	}
	if err != nil {
		back(w, r, "/sharing", "", fmt.Errorf("that link is already gone"))
		return
	}
	log.Printf("sharing: busy link %d revoked", id)
	back(w, r, "/sharing", "Link revoked", nil)
}
