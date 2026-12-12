// Package icsfeed polls a private iCalendar feed link: Google's "Secret
// address in iCal format", iCloud, Outlook and most other calendars.
//
// The URL is the credential, so it is stored sealed and never appears in an
// error or log. Polls use conditional GET. The calendar logic is calsync's.
package icsfeed

import (
	"bytes"
	"context"
	"encoding/json"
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

// Creds is the account's credentials JSON.
type Creds struct {
	URL    string   `json:"url"`    // the private feed link (https or webcal)
	Emails []string `json:"emails"` // the owner's addresses, to find invites they have not answered
}

const maxFeed = 20 << 20

type conn struct {
	c      Creds
	loc    *time.Location
	every  time.Duration
	client *http.Client

	mu      sync.Mutex
	etag    string
	lastMod string
	cached  []ical.Event
	fetched bool // a full download succeeded; cached may be empty
}

func parse(raw []byte, loc *time.Location) (*conn, error) {
	var c Creds
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errors.New("credentials are not valid JSON")
	}
	c.URL = strings.TrimSpace(c.URL)
	if strings.HasPrefix(strings.ToLower(c.URL), "webcal://") {
		c.URL = "https://" + c.URL[len("webcal://"):]
	}
	u, err := url.Parse(c.URL)
	if c.URL == "" || err != nil || u.Host == "" {
		return nil, errors.New("url must be the calendar's private feed link")
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("url must use https (or webcal)")
		}
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		// The previous URL is the secret; Go would send it on as Referer.
		req.Header.Del("Referer")
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	return &conn{c: c, loc: loc, every: 5 * time.Minute, client: client}, nil
}

// Factory builds feed connectors that judge "today" in loc.
func Factory(loc *time.Location) connector.Factory {
	return func(raw []byte) (connector.Connector, error) { return parse(raw, loc) }
}

// Run implements connector.Connector.
func (k *conn) Run(ctx context.Context, env connector.Env) error {
	return (&calsync.Syncer{Loc: k.loc, Every: k.every, Fetch: k.fetch}).Run(ctx, env)
}

// fetch downloads the feed, reusing the last parse when the server says 304.
func (k *conn) fetch(ctx context.Context) ([]ical.Event, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.c.URL, nil)
	if err != nil {
		return nil, errors.New("feed link is not valid")
	}
	k.mu.Lock()
	if k.etag != "" {
		req.Header.Set("If-None-Match", k.etag)
	}
	if k.lastMod != "" {
		req.Header.Set("If-Modified-Since", k.lastMod)
	}
	k.mu.Unlock()
	resp, err := k.client.Do(req)
	if err != nil {
		// url.Error carries the URL, which is the secret: report only the host.
		return nil, fmt.Errorf("cannot reach %s", req.URL.Hostname())
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.fetched {
			return k.cached, nil
		}
		return nil, errors.New("feed answered 304 before any full download")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("feed at %s answered HTTP %d", req.URL.Hostname(), resp.StatusCode)
	}
	// A partial calendar would close invites and report events removed, so an
	// oversized or cut-off feed is an error, not a smaller snapshot.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeed+1))
	if err != nil {
		return nil, fmt.Errorf("feed at %s: download interrupted", req.URL.Hostname())
	}
	if len(body) > maxFeed {
		return nil, fmt.Errorf("feed is larger than %d MB", maxFeed>>20)
	}
	if !ical.Complete(body) {
		return nil, errors.New("feed is incomplete or not iCalendar data")
	}
	events, err := ical.Parse(bytes.NewReader(body), k.loc, k.c.Emails)
	if err != nil {
		return nil, errors.New("feed is not iCalendar data")
	}
	k.mu.Lock()
	k.etag, k.lastMod, k.cached, k.fetched = resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), events, true
	k.mu.Unlock()
	return events, nil
}

// Check downloads the feed once, for the owner UI's "Test".
func Check(ctx context.Context, raw []byte) error {
	k, err := parse(raw, time.UTC)
	if err != nil {
		return err
	}
	_, err = k.fetch(ctx)
	return err
}

// Busy returns busy blocks between from and to.
func Busy(ctx context.Context, raw []byte, loc *time.Location, from, to time.Time) ([]busy.Block, error) {
	k, err := parse(raw, loc)
	if err != nil {
		return nil, err
	}
	events, err := k.fetch(ctx)
	if err != nil {
		return nil, err
	}
	return calsync.Busy(events, from, to), nil
}
