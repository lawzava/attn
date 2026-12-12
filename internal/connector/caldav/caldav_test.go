package caldav

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/connector/connectortest"
	"github.com/lawzava/attn/internal/model"
)

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func fakeDAV(t *testing.T, ics func() string) *httptest.Server {
	mux := http.NewServeMux()
	ms := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(207)
		fmt.Fprintf(w, `<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">%s</d:multistatus>`, body)
	}
	ok := `<d:status>HTTP/1.1 200 OK</d:status>`
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			u, p, _ := r.BasicAuth()
			if u != "me@example.org" || p != "app-pw" {
				w.WriteHeader(401)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("/caldav/", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PROPFIND" {
			w.WriteHeader(405)
			return
		}
		ms(w, `<d:response><d:href>/caldav/</d:href><d:propstat><d:prop><d:current-user-principal><d:href>/principals/me/</d:href></d:current-user-principal></d:prop>`+ok+`</d:propstat></d:response>`)
	}))
	mux.HandleFunc("/principals/me/", auth(func(w http.ResponseWriter, r *http.Request) {
		ms(w, `<d:response><d:href>/principals/me/</d:href><d:propstat><d:prop><c:calendar-home-set><d:href>/calendars/me/</d:href></c:calendar-home-set></d:prop>`+ok+`</d:propstat></d:response>`)
	}))
	mux.HandleFunc("/calendars/me/", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Depth") != "1" {
			w.WriteHeader(400)
			return
		}
		ms(w, `<d:response><d:href>/calendars/me/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>`+ok+`</d:propstat></d:response>`+
			`<d:response><d:href>/calendars/me/work/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>Work</d:displayname>`+
			`<c:supported-calendar-component-set><c:comp name="VEVENT"/></c:supported-calendar-component-set></d:prop>`+ok+`</d:propstat></d:response>`+
			`<d:response><d:href>/calendars/me/tasks/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>Tasks</d:displayname>`+
			`<c:supported-calendar-component-set><c:comp name="VTODO"/></c:supported-calendar-component-set></d:prop>`+ok+`</d:propstat></d:response>`)
	}))
	mux.HandleFunc("/calendars/me/work/", auth(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "REPORT" || !strings.Contains(string(body), "time-range") {
			w.WriteHeader(400)
			return
		}
		ms(w, `<d:response><d:href>/calendars/me/work/1.ics</d:href><d:propstat><d:prop><d:getetag>"1"</d:getetag><c:calendar-data>`+esc(ics())+`</c:calendar-data></d:prop>`+ok+`</d:propstat></d:response>`)
	}))
	mux.HandleFunc("/calendars/me/tasks/", func(w http.ResponseWriter, r *http.Request) {
		t.Error("a calendar without VEVENT was queried")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func ics(now time.Time) string {
	f := func(t time.Time) string { return t.UTC().Format("20060102T150405Z") }
	return "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:inv@x\r\nDTSTART:" + f(now.Add(48*time.Hour)) + "\r\nDTEND:" + f(now.Add(49*time.Hour)) +
		"\r\nSUMMARY:Board meeting\r\nORGANIZER;CN=Casey:mailto:casey@example.com\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:me@example.org\r\nEND:VEVENT\r\n" +
		"BEGIN:VEVENT\r\nUID:soon@x\r\nDTSTART:" + f(now.Add(4*time.Minute)) + "\r\nDTEND:" + f(now.Add(30*time.Minute)) + "\r\nSUMMARY:Dentist\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
}

func creds(srv *httptest.Server, pw string) []byte {
	return []byte(fmt.Sprintf(`{"url":%q,"username":"me@example.org","password":%q}`, srv.URL+"/caldav/", pw))
}

func TestCalDAVSync(t *testing.T) {
	now := time.Now()
	srv := fakeDAV(t, func() string { return ics(now) })
	c, err := Factory(time.UTC)(creds(srv, "app-pw"))
	if err != nil {
		t.Fatal(err)
	}
	sink := connectortest.New(t, "caldav", "caldav:mailbox")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, sink.Env("", nil)) }()
	connectortest.Eventually(t, "items", func() bool { return len(sink.Open(t)) == 2 })
	kinds := map[model.Kind]bool{}
	for _, it := range sink.Open(t) {
		kinds[it.Kind] = true
	}
	if !kinds[model.KindInvite] || !kinds[model.KindEventSoon] {
		t.Fatalf("kinds %v", kinds)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCheckAndBusy(t *testing.T) {
	now := time.Now()
	srv := fakeDAV(t, func() string { return ics(now) })
	if err := Check(context.Background(), creds(srv, "app-pw")); err != nil {
		t.Fatal(err)
	}
	err := Check(context.Background(), creds(srv, "wrong"))
	if err == nil || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("wrong password: %v", err)
	}
	blocks, err := Busy(context.Background(), creds(srv, "app-pw"), time.UTC, now, now.Add(72*time.Hour))
	if err != nil || len(blocks) != 2 {
		t.Fatalf("busy %v %v", blocks, err)
	}
}

func TestCreds(t *testing.T) {
	for _, c := range []string{`{}`, `{"username":"u","password":"p","url":"http://dav.example/"}`, `{"username":"u"}`} {
		if _, err := Factory(time.UTC)([]byte(c)); err == nil {
			t.Errorf("accepted %s", c)
		}
	}
	if _, err := Factory(time.UTC)([]byte(`{"username":"u@example.org","password":"p"}`)); err != nil {
		t.Fatalf("mailbox.org default url: %v", err)
	}
}

func TestUsernameIsAlwaysAnOwnerAddress(t *testing.T) {
	cl, err := parse([]byte(`{"username":"me@example.org","password":"p","emails":["alias@example.org"]}`), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cl.c.Emails, ",") != "alias@example.org,me@example.org" {
		t.Fatalf("emails %v", cl.c.Emails)
	}
}

// Credentials are sent with every request, so a redirect to another host is refused.
func TestRedirectToAnotherHostIsRefused(t *testing.T) {
	var leaked atomic.Bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); ok {
			leaked.Store(true)
		}
		w.WriteHeader(207)
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/caldav/", http.StatusMovedPermanently)
	}))
	defer srv.Close()
	err := Check(context.Background(), creds(srv, "app-pw"))
	if err == nil || leaked.Load() {
		t.Fatalf("err=%v leaked=%t", err, leaked.Load())
	}
}

// A discovered href on another host must not receive the credentials.
func TestDiscoveredHrefOnAnotherHostIsRefused(t *testing.T) {
	var leaked atomic.Bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); ok {
			leaked.Store(true)
		}
		w.WriteHeader(207)
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(207)
		fmt.Fprintf(w, `<d:multistatus xmlns:d="DAV:"><d:response><d:href>/caldav/</d:href><d:propstat><d:prop><d:current-user-principal><d:href>%s/p/</d:href></d:current-user-principal></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`, evil.URL)
	}))
	defer srv.Close()
	if err := Check(context.Background(), creds(srv, "app-pw")); err == nil || leaked.Load() {
		t.Fatalf("err=%v leaked=%t", err, leaked.Load())
	}
}
