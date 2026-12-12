// Package gcal watches Google calendars through the Calendar REST API with
// incremental sync.
//
// Each calendar keeps a syncToken. The first sync lists events from a day
// ago onward and raises only pending invites; later syncs send only the
// token and raise invites, and changes or cancellations to today's events.
// A 410 means the token expired: the connector forgets it and syncs in full.
// A separate query for the next ten minutes raises "starts soon" items, which
// expire when the event ends. One calendar event collapses into one item;
// the iCal UID and recurrence id merge it with the same event from another source.
//
// Scopes: calendar.events.readonly and calendar.calendarlist.readonly. The
// OAuth client must be in Production: Testing refresh tokens expire in 7 days.
package gcal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/lawzava/attn/internal/busy"
	"github.com/lawzava/attn/internal/connector"
	"github.com/lawzava/attn/internal/model"
)

// Scopes requested by the connect flow.
var Scopes = []string{
	"https://www.googleapis.com/auth/calendar.events.readonly",
	"https://www.googleapis.com/auth/calendar.calendarlist.readonly",
}

// Creds is the account's credentials JSON.
type Creds struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	RefreshToken string   `json:"refresh_token"` // written by the owner UI's Connect flow
	Calendars    []string `json:"calendars"`     // default ["primary"]
	// Test hooks, accepted only for loopback hosts.
	APIBase  string `json:"api_base,omitempty"`
	TokenURL string `json:"token_url,omitempty"`
}

const defaultAPI = "https://www.googleapis.com/calendar/v3"

// Conn is the calendar connector.
type Conn struct {
	c     Creds
	api   string
	oauth *oauth2.Config
	loc   *time.Location
	every time.Duration
	soon  time.Duration
}

func loopback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// ParseCreds validates the JSON shared by the connector and the connect flow.
func ParseCreds(raw []byte) (Creds, error) {
	var c Creds
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, errors.New("credentials are not valid JSON")
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return c, errors.New("credentials lack client_id or client_secret")
	}
	for _, u := range []string{c.APIBase, c.TokenURL} {
		if u != "" && !loopback(u) {
			return c, errors.New("api_base and token_url are test hooks for loopback hosts only")
		}
	}
	if len(c.Calendars) == 0 {
		c.Calendars = []string{"primary"}
	}
	return c, nil
}

// OAuthConfig returns the OAuth client for a set of credentials.
func OAuthConfig(c Creds, redirect string) *oauth2.Config {
	// Google's endpoints, written out to avoid golang.org/x/oauth2/google and its
	// cloud metadata dependency.
	ep := oauth2.Endpoint{AuthURL: "https://accounts.google.com/o/oauth2/auth",
		TokenURL: "https://oauth2.googleapis.com/token", AuthStyle: oauth2.AuthStyleInParams}
	if c.TokenURL != "" {
		ep.TokenURL = c.TokenURL
	}
	return &oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: ep,
		Scopes: Scopes, RedirectURL: redirect}
}

// New builds a connector that judges "today" in the local zone.
func New(raw []byte) (connector.Connector, error) { return Factory(time.Local)(raw) }

// Factory builds connectors that judge "today" in loc.
func Factory(loc *time.Location) connector.Factory {
	return func(raw []byte) (connector.Connector, error) {
		c, err := ParseCreds(raw)
		if err != nil {
			return nil, err
		}
		if c.RefreshToken == "" {
			return nil, errors.New("not connected: use Connect account on the Sources page")
		}
		api := defaultAPI
		if c.APIBase != "" {
			api = strings.TrimRight(c.APIBase, "/")
		}
		return &Conn{c: c, api: api, oauth: OAuthConfig(c, ""), loc: loc, every: 3 * time.Minute, soon: 10 * time.Minute}, nil
	}
}

type when struct {
	DateTime *time.Time `json:"dateTime"`
	Date     string     `json:"date"`
}

func (w when) time(loc *time.Location) (time.Time, bool) {
	if w.DateTime != nil {
		return *w.DateTime, true
	}
	if t, err := time.ParseInLocation("2006-01-02", w.Date, loc); err == nil {
		return t, false
	}
	return time.Time{}, false
}

type person struct {
	Email          string `json:"email"`
	DisplayName    string `json:"displayName"`
	Self           bool   `json:"self"`
	ResponseStatus string `json:"responseStatus"`
}

type event struct {
	ID                string    `json:"id"`
	ICalUID           string    `json:"iCalUID"`
	Status            string    `json:"status"`
	Transparency      string    `json:"transparency"` // "transparent" means the event shows as free
	Summary           string    `json:"summary"`
	HTMLLink          string    `json:"htmlLink"`
	Updated           time.Time `json:"updated"`
	Start             when      `json:"start"`
	End               when      `json:"end"`
	RecurringEventID  string    `json:"recurringEventId"`
	OriginalStartTime *when     `json:"originalStartTime"`
	Recurrence        []string  `json:"recurrence"`
	Organizer         person    `json:"organizer"`
	Attendees         []person  `json:"attendees"`
}

func (e event) self() *person {
	for i := range e.Attendees {
		if e.Attendees[i].Self {
			return &e.Attendees[i]
		}
	}
	return nil
}

func (e event) actor() string {
	if e.Organizer.DisplayName != "" {
		return e.Organizer.DisplayName
	}
	return e.Organizer.Email
}

type listResponse struct {
	Items         []event `json:"items"`
	NextPageToken string  `json:"nextPageToken"`
	NextSyncToken string  `json:"nextSyncToken"`
}

var errGone = errors.New("sync token expired")

type cursor struct {
	Tokens map[string]string `json:"tokens"`
}

// Run implements connector.Connector.
func (k *Conn) Run(ctx context.Context, env connector.Env) error {
	var cur cursor
	_ = json.Unmarshal([]byte(env.Account.Cursor), &cur)
	if cur.Tokens == nil {
		cur.Tokens = map[string]string{}
	}
	tok := &oauth2.Token{RefreshToken: k.c.RefreshToken}
	octx := context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: 20 * time.Second})
	client := oauth2.NewClient(octx, k.oauth.TokenSource(octx, tok))
	client.Timeout = 20 * time.Second

	t := time.NewTicker(k.every)
	defer t.Stop()
	for {
		for _, cal := range k.c.Calendars {
			if err := k.syncCalendar(ctx, env, client, cal, &cur); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			if err := k.soonWindow(ctx, env, client, cal); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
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

func (k *Conn) list(ctx context.Context, wait func(context.Context) error, client *http.Client, cal string, q url.Values) (listResponse, error) {
	var r listResponse
	if err := wait(ctx); err != nil {
		return r, err
	}
	u := k.api + "/calendars/" + url.PathEscape(cal) + "/events?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return r, err
	}
	resp, err := client.Do(req)
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) {
			return r, fmt.Errorf("token refresh refused (HTTP %d): reconnect the account", re.Response.StatusCode)
		}
		return r, errors.New("calendar request failed")
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusGone:
		return r, errGone
	case resp.StatusCode != http.StatusOK:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return r, fmt.Errorf("events.list: HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&r); err != nil {
		return r, errors.New("events.list: unreadable response")
	}
	return r, nil
}

// syncCalendar runs one full or incremental sync, then stores the new token.
func (k *Conn) syncCalendar(ctx context.Context, env connector.Env, client *http.Client, cal string, cur *cursor) error {
	token := cur.Tokens[cal]
	initial := token == ""
	q := url.Values{"showDeleted": {"true"}, "maxResults": {"250"}}
	if initial {
		q.Set("timeMin", env.Now().Add(-24*time.Hour).UTC().Format(time.RFC3339))
	} else {
		q.Set("syncToken", token)
	}
	var next string
	for {
		r, err := k.list(ctx, env.Budget.Wait, client, cal, q)
		if errors.Is(err, errGone) {
			delete(cur.Tokens, cal)
			b, _ := json.Marshal(cur)
			_ = env.Sink.SaveCursor(ctx, string(b))
			return k.syncCalendar(ctx, env, client, cal, cur)
		}
		if err != nil {
			return err
		}
		for _, e := range r.Items {
			if err := k.apply(ctx, env, cal, e, initial); err != nil {
				return err
			}
		}
		if r.NextPageToken == "" {
			next = r.NextSyncToken
			break
		}
		q.Set("pageToken", r.NextPageToken)
	}
	if next != "" {
		cur.Tokens[cal] = next
		b, _ := json.Marshal(cur)
		return env.Sink.SaveCursor(ctx, string(b))
	}
	return nil
}

func (k *Conn) keys(cal string, e event) (objectID string, corr []string) {
	objectID = cal + "/" + e.ID
	corr = []string{"gcal:" + objectID}
	if e.ICalUID != "" {
		rid := ""
		if e.OriginalStartTime != nil {
			if t, ok := e.OriginalStartTime.time(k.loc); ok || !t.IsZero() {
				rid = t.UTC().Format("20060102T150405Z")
			}
		}
		corr = append(corr, "ical:"+e.ICalUID+"/"+rid)
	}
	return objectID, corr
}

// apply turns one changed event into at most one observation.
func (k *Conn) apply(ctx context.Context, env connector.Env, cal string, e event, initial bool) error {
	if len(e.Recurrence) > 0 {
		return nil // a series master; its instances arrive as their own events
	}
	now := env.Now()
	obj, corr := k.keys(cal, e)
	start, timed := e.Start.time(k.loc)
	if e.OriginalStartTime != nil && start.IsZero() {
		start, timed = e.OriginalStartTime.time(k.loc)
	}
	o := model.Observation{ObjectID: obj, OccurrenceKey: "event/" + obj, CorrelationKeys: corr,
		Revision: e.Updated.UTC().Format(time.RFC3339Nano), OccurredAt: e.Updated, Actor: e.actor(),
		Summary: e.Summary, Link: e.HTMLLink}
	o.DeliveryID = "evt/" + obj + "/" + o.Revision
	self := e.self()
	today := sameDay(start.In(k.loc), now.In(k.loc))

	switch {
	case e.Status == "cancelled":
		if initial || !today {
			o.SourceState = model.StateEnded // nothing to show; close any invite for it
			break
		}
		o.SourceState, o.Kind, o.Severity = model.StateNew, model.KindEventChanged, model.Attention
		if o.Summary == "" {
			o.Summary = "An event today was cancelled"
		} else {
			o.Summary = "Cancelled: " + o.Summary
		}
	case self != nil && self.ResponseStatus == "needsAction" && !e.Organizer.Self && start.After(now):
		o.SourceState, o.Kind = model.StateNew, model.KindInvite
	case self != nil && (self.ResponseStatus == "accepted" || self.ResponseStatus == "declined" || self.ResponseStatus == "tentative"):
		if !initial && today && timed && start.After(now) && !e.Organizer.Self && self.ResponseStatus != "declined" {
			o.SourceState, o.Kind = model.StateNew, model.KindEventChanged
			break
		}
		o.SourceState = model.StateDeclined // answered: close a pending invite item
	default:
		if !initial && today && timed && start.After(now) && !e.Organizer.Self {
			o.SourceState, o.Kind = model.StateNew, model.KindEventChanged
			break
		}
		o.SourceState = model.StateIgnored
	}
	_, err := env.Sink.Ingest(ctx, o)
	return err
}

func sameDay(a, b time.Time) bool {
	ay, am, ad := a.Date()
	by, bm, bd := b.Date()
	return ay == by && am == bm && ad == bd
}

// soonWindow raises timed events starting within the next ten minutes.
func (k *Conn) soonWindow(ctx context.Context, env connector.Env, client *http.Client, cal string) error {
	now := env.Now()
	q := url.Values{"singleEvents": {"true"}, "orderBy": {"startTime"}, "maxResults": {"20"},
		"timeMin": {now.UTC().Format(time.RFC3339)}, "timeMax": {now.Add(k.soon).UTC().Format(time.RFC3339)}}
	r, err := k.list(ctx, env.Budget.Wait, client, cal, q)
	if err != nil {
		return err
	}
	for _, e := range r.Items {
		start, timed := e.Start.time(k.loc)
		if !timed || e.Status == "cancelled" || !start.After(now) || start.Sub(now) > k.soon {
			continue
		}
		if s := e.self(); s != nil && s.ResponseStatus == "declined" {
			continue
		}
		end, _ := e.End.time(k.loc)
		if end.Before(start) {
			end = start.Add(time.Hour)
		}
		obj, corr := k.keys(cal, e)
		if _, err := env.Sink.Ingest(ctx, model.Observation{
			DeliveryID: fmt.Sprintf("soon/%s/%d", obj, start.Unix()), ObjectID: obj, OccurrenceKey: "soon/" + obj,
			CorrelationKeys: corr[1:], SourceState: model.StateNew, Kind: model.KindEventSoon,
			Summary: e.Summary, Actor: e.actor(), Link: e.HTMLLink, OccurredAt: now, DueAt: start, ExpiresAt: end,
		}); err != nil {
			return err
		}
	}
	return nil
}

// Busy returns the account's busy blocks between from and to, across its
// configured calendars. Free (transparent), declined and cancelled events do
// not count. Only start and end leave this function.
func Busy(ctx context.Context, raw []byte, loc *time.Location, from, to time.Time) ([]busy.Block, error) {
	c, err := Factory(loc)(raw)
	if err != nil {
		return nil, err
	}
	k := c.(*Conn)
	tok := &oauth2.Token{RefreshToken: k.c.RefreshToken}
	octx := context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: 20 * time.Second})
	client := oauth2.NewClient(octx, k.oauth.TokenSource(octx, tok))
	noWait := func(context.Context) error { return nil }
	var out []busy.Block
	for _, cal := range k.c.Calendars {
		q := url.Values{"singleEvents": {"true"}, "orderBy": {"startTime"}, "maxResults": {"250"},
			"timeMin": {from.UTC().Format(time.RFC3339)}, "timeMax": {to.UTC().Format(time.RFC3339)}}
		complete := false
		for page := 0; page < 10; page++ {
			r, err := k.list(ctx, noWait, client, cal, q)
			if err != nil {
				return nil, err
			}
			for _, e := range r.Items {
				if e.Status == "cancelled" || e.Transparency == "transparent" {
					continue
				}
				if s := e.self(); s != nil && s.ResponseStatus == "declined" {
					continue
				}
				start, _ := e.Start.time(k.loc)
				end, _ := e.End.time(k.loc)
				if !end.After(start) {
					continue
				}
				out = append(out, busy.Block{Start: start, End: end})
			}
			if r.NextPageToken == "" {
				complete = true
				break
			}
			q.Set("pageToken", r.NextPageToken)
		}
		// A partial list would show busy time as free; refuse instead.
		if !complete {
			return nil, errors.New("calendar has too many events to list completely")
		}
	}
	return out, nil
}
