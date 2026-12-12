package icsfeed

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/connector/connectortest"
	"github.com/lawzava/attn/internal/model"
)

const secretPath = "/calendar/ical/me%40example.com/private-SECRET123/basic.ics"

func feed(now time.Time) string {
	f := func(t time.Time) string { return t.UTC().Format("20060102T150405Z") }
	return "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:soon@x\r\nDTSTART:" + f(now.Add(3*time.Minute)) + "\r\nDTEND:" + f(now.Add(30*time.Minute)) +
		"\r\nSUMMARY:Call with bank\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
}

func TestFeedSyncUsesConditionalGET(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	now := time.Now()
	var hits, notModified atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.EscapedPath() != secretPath {
			w.WriteHeader(404)
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			notModified.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		fmt.Fprint(w, feed(now))
	}))
	defer srv.Close()
	c, err := Factory(time.UTC)([]byte(fmt.Sprintf(`{"url":%q,"emails":["me@example.com"]}`, srv.URL+secretPath)))
	if err != nil {
		t.Fatal(err)
	}
	c.(*conn).every = 30 * time.Millisecond
	sink := connectortest.New(t, "ics", "ics:google")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, sink.Env("", nil)) }()
	connectortest.Eventually(t, "soon item", func() bool {
		items := sink.Open(t)
		return len(items) == 1 && items[0].Kind == model.KindEventSoon
	})
	connectortest.Eventually(t, "a 304", func() bool { return notModified.Load() > 0 })
	if items := sink.Open(t); len(items) != 1 {
		t.Fatalf("a 304 changed items: %d", len(items))
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "SECRET123") {
		t.Fatal("log carries the secret feed URL")
	}
}

func TestErrorsHideTheURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	defer srv.Close()
	err := Check(context.Background(), []byte(fmt.Sprintf(`{"url":%q}`, srv.URL+secretPath)))
	if err == nil || strings.Contains(err.Error(), "SECRET123") || strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("error %v", err)
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	err = Check(context.Background(), []byte(fmt.Sprintf(`{"url":%q}`, closed.URL+secretPath)))
	if err == nil || strings.Contains(err.Error(), "SECRET123") {
		t.Fatalf("network error %v", err)
	}
}

func TestCreds(t *testing.T) {
	for _, c := range []string{`{}`, `{"url":"http://calendar.example/x.ics"}`, `{"url":"ftp://x/y.ics"}`} {
		if _, err := Factory(time.UTC)([]byte(c)); err == nil {
			t.Errorf("accepted %s", c)
		}
	}
	c, err := Factory(time.UTC)([]byte(`{"url":"webcal://p01-calendars.icloud.com/published/2/x"}`))
	if err != nil || !strings.HasPrefix(c.(*conn).c.URL, "https://") {
		t.Fatalf("webcal: %v", err)
	}
}

// A redirect must not carry the secret URL in Referer.
func TestRedirectDropsReferer(t *testing.T) {
	var referer atomic.Value
	referer.Store("unset")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		referer.Store(r.Header.Get("Referer"))
		fmt.Fprint(w, "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n")
	}))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/moved.ics", http.StatusFound)
	}))
	defer src.Close()
	if err := Check(context.Background(), []byte(fmt.Sprintf(`{"url":%q}`, src.URL+secretPath))); err != nil {
		t.Fatal(err)
	}
	if r := referer.Load().(string); r != "" {
		t.Fatalf("Referer %q", r)
	}
}

func TestOversizedOrTruncatedFeedIsRefused(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "BEGIN:VCALENDAR\r\nX-PAD:"+strings.Repeat("a", maxFeed)+"\r\nEND:VCALENDAR\r\n")
	}))
	defer big.Close()
	if err := Check(context.Background(), []byte(fmt.Sprintf(`{"url":%q}`, big.URL+"/f.ics"))); err == nil {
		t.Fatal("oversized feed accepted")
	}
	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTART:20261030T090000Z\r\nEND:VEVENT\r\n")
	}))
	defer cut.Close()
	if err := Check(context.Background(), []byte(fmt.Sprintf(`{"url":%q}`, cut.URL+"/f.ics"))); err == nil {
		t.Fatal("truncated feed accepted")
	}
}

func TestEmptyCalendarThen304(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) > 1 {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"e"`)
		fmt.Fprint(w, "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n")
	}))
	defer srv.Close()
	k, _ := parse([]byte(fmt.Sprintf(`{"url":%q}`, srv.URL+"/f.ics")), time.UTC)
	for i := 0; i < 2; i++ {
		if _, err := k.fetch(context.Background()); err != nil {
			t.Fatalf("fetch %d: %v", i, err)
		}
	}
}
