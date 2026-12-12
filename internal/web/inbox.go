package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/safelink"
	"github.com/lawzava/attn/internal/store"
)

func funcs(cfg Config) template.FuncMap {
	names := map[string]string{"app": "App", "gcal": "Google Calendar", "caldav": "CalDAV",
		"ics": "Calendar feed", "gmail": "Gmail", "imap": "Mail", "donetick": "Donetick",
		"slack": "Slack", "linear": "Linear", "teams": "Teams", "vps": "VPS"}
	return template.FuncMap{
		"sourceReason": func(it model.Item) string {
			_, label, _ := strings.Cut(it.AccountID, ":")
			name := names[it.Source]
			if name == "" {
				name = it.Source
			}
			// Rules often include both the source and account in the reason.
			if it.Reason == "" {
				if label != "" {
					return name + " · " + label
				}
				return name
			}
			if strings.HasPrefix(it.Reason, name+" ") || it.Reason == name {
				return it.Reason
			}
			return name + " · " + it.Reason
		},
		// href renders only allowlisted links. html/template would neuter
		// slack: on its own, so the allowlist is the single gate.
		"href": func(s string) template.URL { return template.URL(safelink.Clean(s)) },
		"ago": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			d := cfg.Now().Sub(t)
			switch {
			case d < time.Minute:
				return "just now"
			case d < time.Hour:
				return fmt.Sprintf("%d min ago", int(d.Minutes()))
			case d < 24*time.Hour:
				return fmt.Sprintf("%d h ago", int(d.Hours()))
			}
			return fmt.Sprintf("%d d ago", int(d.Hours()/24))
		},
		"multiline": func(s string) bool { return strings.Contains(s, "\n") },
		"local": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.In(cfg.Loc).Format("Mon 2 Jan 2006 15:04 MST")
		},
	}
}

type inboxView struct {
	Title        string
	View         string
	Items        []model.Item
	Priority     model.Severity
	OwnerCounts  bool
	HouseholdMax int
	Demo         bool
	Flash        string
	IsError      bool
	Accounts     []store.Account
	Connect      map[string]string
	Types        []SourceType
	RefStatuses  []store.RefStatus
}

func (s *Server) inbox(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	view := r.URL.Query().Get("view")
	filter := store.ListOpen
	switch view {
	case "parked":
		filter = store.ListParked
	case "resolved":
		filter = store.ListResolved
	default:
		view = "open"
	}
	priority := model.Severity(r.URL.Query().Get("priority"))
	if !priority.Valid() {
		priority = ""
	}
	items, err := s.st.ItemsByPriority(ctx, filter, s.cfg.Now(), priority)
	if err != nil {
		log.Printf("inbox: %v", err)
		http.Error(w, "inbox unavailable", http.StatusInternalServerError)
		return
	}
	v := inboxView{Title: "Inbox", View: view, Items: items, Flash: r.URL.Query().Get("msg"), IsError: r.URL.Query().Get("err") == "1"}
	v.Priority = priority
	v.Demo = s.cfg.Demo
	if view == "parked" {
		v.Title = "Later"
	} else if view == "resolved" {
		v.Title = "Done"
	}
	v.OwnerCounts, v.HouseholdMax = s.cfg.OwnerCounts, s.cfg.HouseholdMax
	s.render(w, "inbox.html", v)
}

func (s *Server) sources(w http.ResponseWriter, r *http.Request) {
	accounts, err := s.st.Accounts(r.Context())
	if err != nil {
		http.Error(w, "sources unavailable", http.StatusInternalServerError)
		return
	}
	refs, err := s.st.RefStatuses(r.Context())
	if err != nil {
		http.Error(w, "sources unavailable", http.StatusInternalServerError)
		return
	}
	s.render(w, "sources.html", inboxView{Title: "Sources", View: "sources", Accounts: accounts, Connect: s.cfg.Connect, Types: s.cfg.SourceTypes,
		RefStatuses: refs, OwnerCounts: s.cfg.OwnerCounts, HouseholdMax: s.cfg.HouseholdMax,
		Flash: r.URL.Query().Get("msg"), IsError: r.URL.Query().Get("err") == "1"})
}

func back(w http.ResponseWriter, r *http.Request, to, msg string, err error) {
	q := url.Values{}
	if err != nil {
		q.Set("err", "1")
		msg = err.Error()
	}
	if msg != "" {
		q.Set("msg", msg)
	}
	target := to
	if len(q) > 0 {
		sep := "?"
		if strings.Contains(to, "?") {
			sep = "&"
		}
		target += sep + q.Encode()
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// snoozeUntil turns a form choice into a time in the owner's zone.
func (s *Server) snoozeUntil(choice string) (time.Time, error) {
	now := s.cfg.Now().In(s.cfg.Loc)
	morning := func(days int) time.Time {
		return time.Date(now.Year(), now.Month(), now.Day()+days, 8, 0, 0, 0, s.cfg.Loc)
	}
	switch choice {
	case "1h":
		return now.Add(time.Hour), nil
	case "3h":
		return now.Add(3 * time.Hour), nil
	case "tomorrow":
		return morning(1), nil
	case "monday":
		days := (8 - int(now.Weekday())) % 7
		if days == 0 {
			days = 7
		}
		return morning(days), nil
	}
	return time.Time{}, errors.New("pick how long to snooze")
}

func (s *Server) itemAction(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	_ = r.ParseForm()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctx, now := r.Context(), s.cfg.Now()
	q := url.Values{}
	if v := r.PostForm.Get("view"); v == "parked" || v == "resolved" {
		q.Set("view", v)
	}
	if p := model.Severity(r.PostForm.Get("priority")); p.Valid() {
		q.Set("priority", string(p))
	}
	to := "/"
	if len(q) > 0 {
		to += "?" + q.Encode()
	}
	var msg string
	switch r.PathValue("action") {
	case "ack":
		err, msg = s.st.Ack(ctx, id, now), "In Later until the next activity"
	case "return":
		err, msg = s.st.ReturnToInbox(ctx, id, now), "Returned to inbox"
		if errors.Is(err, store.ErrNotFound) {
			err = errors.New("that item is no longer available in Later")
		}
	case "dismiss":
		err, msg = s.st.Dismiss(ctx, id, now), "Done"
	case "snooze":
		var until time.Time
		if until, err = s.snoozeUntil(r.PostForm.Get("for")); err == nil {
			err, msg = s.st.Snooze(ctx, id, until, now), "Snoozed until "+until.In(s.cfg.Loc).Format("Mon 15:04")
		}
	case "share":
		err, msg = s.st.Share(ctx, id, r.PostForm.Get("text"), now), "Opted in to the household feed"
	case "unshare":
		err, msg = s.st.Unshare(ctx, id, now), "Removed from the household feed"
	default:
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		err = errors.New("that item is already resolved")
	}
	back(w, r, to, msg, err)
}

func (s *Server) sourceAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var err error
	var msg string
	switch r.PathValue("action") {
	case "enable":
		err, msg = s.st.SetEnabled(r.Context(), id, true), id+" enabled; it starts within a minute"
	case "disable":
		err, msg = s.st.SetEnabled(r.Context(), id, false), id+" disabled"
	default:
		http.NotFound(w, r)
		return
	}
	log.Printf("sources: %s %s", id, r.PathValue("action"))
	back(w, r, "/sources", msg, err)
}

// setCreds stores credentials typed into the owner UI. The JSON is sealed
// before it reaches the database and is never echoed back.
func (s *Server) setCreds(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		back(w, r, "/sources", "", errors.New("credentials over 32 KB"))
		return
	}
	id := strings.TrimSpace(r.PostForm.Get("account"))
	raw := strings.TrimSpace(r.PostForm.Get("creds"))
	if _, _, err := store.SplitAccountID(id); err != nil {
		back(w, r, "/sources", "", err)
		return
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		back(w, r, "/sources", "", errors.New("credentials must be a JSON object"))
		return
	}
	if err := checkDestination(id, obj); err != nil {
		back(w, r, "/sources", "", err)
		return
	}
	if err := s.st.SetCreds(r.Context(), id, []byte(raw)); err != nil {
		back(w, r, "/sources", "", err)
		return
	}
	log.Printf("sources: credentials set for %s", id)
	back(w, r, "/sources", "Credentials saved for "+id, nil)
}

type householdItem struct {
	ID       int64          `json:"id"`
	Kind     model.Kind     `json:"kind"`
	Severity model.Severity `json:"severity"`
	Text     string         `json:"text"`
	Since    time.Time      `json:"since"`
}

type ownerCounts struct {
	Name      string `json:"name"`
	Urgent    int    `json:"urgent"`
	Attention int    `json:"attention"`
}

type householdHealth struct {
	OK    bool     `json:"ok"`
	Stale []string `json:"stale"`
}

type householdFeed struct {
	GeneratedAt time.Time       `json:"generated_at"`
	ExpiresAt   time.Time       `json:"expires_at"`
	Health      householdHealth `json:"health"`
	Owner       *ownerCounts    `json:"owner,omitempty"`
	Items       []householdItem `json:"items"`
}

// feedTTL tells the kitchen screen when to treat this answer as stale.
const feedTTL = 2 * time.Minute

// household serves the kitchen screen's feed. The bearer middleware already
// admitted only a household:read token; this re-checks it. Item text comes
// only from household_text, which the owner wrote for the household.
func (s *Server) household(w http.ResponseWriter, r *http.Request) {
	tok, ok := r.Context().Value(tokenKey).(store.Token)
	if !ok || tok.Scope != store.ScopeHousehold {
		jsonError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	ctx, now := r.Context(), s.cfg.Now().UTC()
	items, err := s.st.HouseholdItems(ctx, s.cfg.HouseholdMax, now)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "unavailable")
		return
	}
	feed := householdFeed{GeneratedAt: now, ExpiresAt: now.Add(feedTTL),
		Health: householdHealth{OK: true, Stale: []string{}}, Items: []householdItem{}}
	if s.cfg.Health != nil {
		ok, stale := s.cfg.Health(ctx)
		feed.Health.OK = ok
		if stale != nil {
			feed.Health.Stale = stale
		}
	}
	if s.cfg.OwnerCounts {
		u, a, err := s.st.OwnerCounts(ctx, now)
		if err != nil {
			jsonError(w, http.StatusInternalServerError, "unavailable")
			return
		}
		feed.Owner = &ownerCounts{Name: s.cfg.OwnerName, Urgent: u, Attention: a}
	}
	for _, it := range items {
		feed.Items = append(feed.Items, householdItem{ID: it.ID, Kind: it.Kind, Severity: it.Severity, Text: it.Text, Since: it.Since.UTC()})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, feed)
}
