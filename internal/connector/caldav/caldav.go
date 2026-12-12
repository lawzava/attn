// Package caldav reads calendars over CalDAV (RFC 4791), e.g. mailbox.org.
//
// It discovers the account's calendars (current-user-principal, then
// calendar-home-set, then the calendar collections that hold events) and
// queries each for events in a time range. It only reads. The calendar logic
// itself is calsync's.
package caldav

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lawzava/attn/internal/busy"
	"github.com/lawzava/attn/internal/connector"
	"github.com/lawzava/attn/internal/connector/calsync"
	"github.com/lawzava/attn/internal/ical"
)

// DefaultURL is mailbox.org's CalDAV root.
const DefaultURL = "https://dav.mailbox.org/caldav/"

// Creds is the account's credentials JSON.
type Creds struct {
	URL       string   `json:"url"`       // CalDAV root; default mailbox.org
	Username  string   `json:"username"`  // usually the email address
	Password  string   `json:"password"`  // an app password allowed for CalDAV
	Calendars []string `json:"calendars"` // display names to include; empty means all
	Emails    []string `json:"emails"`    // the owner's addresses for invites; default the username
}

type client struct {
	c    Creds
	base *url.URL
	http *http.Client
	loc  *time.Location

	mu   sync.Mutex
	cals []string // discovered calendar URLs
}

func parse(raw []byte, loc *time.Location) (*client, error) {
	var c Creds
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errors.New("credentials are not valid JSON")
	}
	if c.Username == "" || c.Password == "" {
		return nil, errors.New("credentials lack username or password")
	}
	if c.URL == "" {
		c.URL = DefaultURL
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return nil, errors.New("url is not a CalDAV address")
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("url must use https")
		}
	}
	// The login address always counts as the owner's; listed aliases add to it.
	c.Emails = append(c.Emails, c.Username)
	cl := &client{c: c, base: u, loc: loc}
	// Redirects are followed by hand: Go turns a redirected PROPFIND into a GET.
	cl.http = &http.Client{Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return cl, nil
}

// Factory builds CalDAV connectors that judge "today" in loc.
func Factory(loc *time.Location) connector.Factory {
	return func(raw []byte) (connector.Connector, error) {
		cl, err := parse(raw, loc)
		if err != nil {
			return nil, err
		}
		return &conn{cl: cl}, nil
	}
}

type conn struct{ cl *client }

// Run implements connector.Connector.
func (k *conn) Run(ctx context.Context, env connector.Env) error {
	s := &calsync.Syncer{Loc: k.cl.loc, Every: 5 * time.Minute,
		Fetch: func(ctx context.Context) ([]ical.Event, error) {
			now := env.Now()
			return k.cl.events(ctx, now.Add(-24*time.Hour), now.Add(91*24*time.Hour))
		}}
	return s.Run(ctx, env)
}

// Check discovers the calendars and reads them once, for the owner UI's "Test".
func Check(ctx context.Context, raw []byte) error {
	cl, err := parse(raw, time.UTC)
	if err != nil {
		return err
	}
	now := time.Now()
	_, err = cl.events(ctx, now, now.Add(24*time.Hour))
	return err
}

// Busy returns busy blocks between from and to.
func Busy(ctx context.Context, raw []byte, loc *time.Location, from, to time.Time) ([]busy.Block, error) {
	cl, err := parse(raw, loc)
	if err != nil {
		return nil, err
	}
	events, err := cl.events(ctx, from, to)
	if err != nil {
		return nil, err
	}
	return calsync.Busy(events, from, to), nil
}

type hrefProp struct {
	Href string `xml:"DAV: href"`
}

type prop struct {
	CurrentUserPrincipal hrefProp `xml:"DAV: current-user-principal"`
	CalendarHome         hrefProp `xml:"urn:ietf:params:xml:ns:caldav calendar-home-set"`
	ResourceType         struct {
		Calendar *struct{} `xml:"urn:ietf:params:xml:ns:caldav calendar"`
	} `xml:"DAV: resourcetype"`
	DisplayName string `xml:"DAV: displayname"`
	Components  struct {
		Comp []struct {
			Name string `xml:"name,attr"`
		} `xml:"urn:ietf:params:xml:ns:caldav comp"`
	} `xml:"urn:ietf:params:xml:ns:caldav supported-calendar-component-set"`
	CalendarData string `xml:"urn:ietf:params:xml:ns:caldav calendar-data"`
}

type response struct {
	Href      string `xml:"DAV: href"`
	Propstats []struct {
		Prop   prop   `xml:"DAV: prop"`
		Status string `xml:"DAV: status"`
	} `xml:"DAV: propstat"`
}

// ok returns the properties the server answered with 200.
func (r response) ok() prop {
	for _, p := range r.Propstats {
		if strings.Contains(p.Status, " 200") {
			return p.Prop
		}
	}
	return prop{}
}

type multistatus struct {
	Responses []response `xml:"DAV: response"`
}

const xmlns = `xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"`

func (cl *client) do(ctx context.Context, method, target, depth, body string) (multistatus, string, error) {
	var ms multistatus
	for hop := 0; hop < 4; hop++ {
		// Basic credentials go with every request, so every request, including
		// ones to hrefs the server returned, must stay on the configured host.
		if t, err := url.Parse(target); err != nil || t.Scheme != cl.base.Scheme || t.Host != cl.base.Host {
			return ms, target, fmt.Errorf("%s pointed to another host; refusing to send credentials there", cl.base.Host)
		}
		req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
		if err != nil {
			return ms, target, err
		}
		req.SetBasicAuth(cl.c.Username, cl.c.Password)
		req.Header.Set("Content-Type", "application/xml; charset=utf-8")
		req.Header.Set("Depth", depth)
		resp, err := cl.http.Do(req)
		if err != nil {
			return ms, target, fmt.Errorf("cannot reach %s", cl.base.Host)
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			return ms, target, errors.New("the server refused the username or app password")
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			loc, err := url.Parse(resp.Header.Get("Location"))
			if err != nil || loc.String() == "" {
				return ms, target, fmt.Errorf("%s %s: bad redirect", method, cl.base.Host)
			}
			cur, _ := url.Parse(target)
			next := cur.ResolveReference(loc)
			// Basic credentials go with every request: never follow them elsewhere.
			if next.Scheme != cur.Scheme || next.Host != cur.Host {
				return ms, target, fmt.Errorf("%s redirected to another host; refusing to send credentials there", cl.base.Host)
			}
			target = next.String()
			continue
		case resp.StatusCode != http.StatusMultiStatus:
			return ms, target, fmt.Errorf("%s: HTTP %d", method, resp.StatusCode)
		}
		if err := xml.NewDecoder(bytes.NewReader(b)).Decode(&ms); err != nil {
			return ms, target, fmt.Errorf("%s: unreadable answer", method)
		}
		return ms, target, nil
	}
	return ms, target, errors.New("too many redirects")
}

func resolve(base, href string) string {
	b, err := url.Parse(base)
	h, err2 := url.Parse(href)
	if err != nil || err2 != nil {
		return href
	}
	return b.ResolveReference(h).String()
}

func firstHref(ms multistatus, pick func(prop) string) string {
	for _, r := range ms.Responses {
		if h := pick(r.ok()); h != "" {
			return h
		}
	}
	return ""
}

// discover finds the calendar collections that hold events.
func (cl *client) discover(ctx context.Context) ([]string, error) {
	ms, at, err := cl.do(ctx, "PROPFIND", cl.base.String(), "0",
		`<?xml version="1.0"?><d:propfind `+xmlns+`><d:prop><d:current-user-principal/></d:prop></d:propfind>`)
	if err != nil {
		return nil, err
	}
	principal := firstHref(ms, func(p prop) string { return p.CurrentUserPrincipal.Href })
	if principal == "" {
		return nil, errors.New("no CalDAV principal at that address")
	}
	principal = resolve(at, principal)
	ms, at, err = cl.do(ctx, "PROPFIND", principal, "0",
		`<?xml version="1.0"?><d:propfind `+xmlns+`><d:prop><c:calendar-home-set/></d:prop></d:propfind>`)
	if err != nil {
		return nil, err
	}
	home := firstHref(ms, func(p prop) string { return p.CalendarHome.Href })
	if home == "" {
		return nil, errors.New("no calendar home for this account")
	}
	home = resolve(at, home)
	ms, at, err = cl.do(ctx, "PROPFIND", home, "1",
		`<?xml version="1.0"?><d:propfind `+xmlns+`><d:prop><d:resourcetype/><d:displayname/><c:supported-calendar-component-set/></d:prop></d:propfind>`)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, n := range cl.c.Calendars {
		want[strings.ToLower(strings.TrimSpace(n))] = true
	}
	var cals []string
	for _, r := range ms.Responses {
		p := r.ok()
		if p.ResourceType.Calendar == nil {
			continue
		}
		events := len(p.Components.Comp) == 0 // no set means every component
		for _, c := range p.Components.Comp {
			events = events || strings.EqualFold(c.Name, "VEVENT")
		}
		if !events || (len(want) > 0 && !want[strings.ToLower(p.DisplayName)]) {
			continue
		}
		cals = append(cals, resolve(at, r.Href))
	}
	if len(cals) == 0 {
		return nil, errors.New("no event calendars found for this account")
	}
	return cals, nil
}

// events reads every calendar's events overlapping [from, to).
func (cl *client) events(ctx context.Context, from, to time.Time) ([]ical.Event, error) {
	cl.mu.Lock()
	cals := cl.cals
	cl.mu.Unlock()
	if cals == nil {
		var err error
		if cals, err = cl.discover(ctx); err != nil {
			return nil, err
		}
		cl.mu.Lock()
		cl.cals = cals
		cl.mu.Unlock()
	}
	f := func(t time.Time) string { return t.UTC().Format("20060102T150405Z") }
	body := `<?xml version="1.0"?><c:calendar-query ` + xmlns + `><d:prop><d:getetag/><c:calendar-data/></d:prop>` +
		`<c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:time-range start="` + f(from) + `" end="` + f(to) + `"/>` +
		`</c:comp-filter></c:comp-filter></c:filter></c:calendar-query>`
	var out []ical.Event
	for _, cal := range cals {
		ms, _, err := cl.do(ctx, "REPORT", cal, "1", body)
		if err != nil {
			cl.mu.Lock()
			cl.cals = nil // re-discover next time
			cl.mu.Unlock()
			return nil, err
		}
		for _, r := range ms.Responses {
			data := r.ok().CalendarData
			if data == "" {
				continue
			}
			evs, err := ical.Parse(strings.NewReader(data), cl.loc, cl.c.Emails)
			if err != nil {
				continue
			}
			out = append(out, evs...)
		}
	}
	return out, nil
}
