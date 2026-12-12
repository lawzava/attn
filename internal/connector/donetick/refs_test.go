package donetick

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/ref"
)

type refTransport func(*http.Request) (*http.Response, error)

func (f refTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDonetickReferenceDoneOpenUnknown(t *testing.T) {
	created := time.Date(2026, 10, 27, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, history string
		code          int
		want          ref.Outcome
	}{
		{"completed", `{"res":[{"choreId":12,"status":1,"performedAt":"2026-10-27T10:00:00Z"}]}`, 200, ref.Done},
		{"long history", `{"res":[` + strings.Repeat(`{"choreId":12,"status":1,"performedAt":"2026-10-27T08:00:00Z"},`, 1000) + `{"choreId":12,"status":1,"performedAt":"2026-10-27T10:00:00Z"}]}`, 200, ref.Done},
		{"old completion", `{"res":[{"choreId":12,"status":1,"performedAt":"2026-10-27T08:00:00Z"}]}`, 200, ref.Open},
		{"skipped", `{"res":[{"choreId":12,"status":2,"performedAt":"2026-10-27T10:00:00Z"}]}`, 200, ref.Open},
		{"none", `{"res":[]}`, 200, ref.Open},
		{"unknown status", `{"res":[{"choreId":12,"status":99,"performedAt":"2026-10-27T10:00:00Z"}]}`, 200, ref.Unknown},
		{"malformed", `{"res":[{"status":1,"performedAt":"nonsense"}]}`, 200, ref.Unknown},
		{"missing field", `{}`, 200, ref.Unknown},
		{"auth", `{}`, 401, ref.Unknown},
		{"rate", `{}`, 429, ref.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New([]byte(`{"url":"https://donetick.invalid","token":"secret"}`))
			if err != nil {
				t.Fatal(err)
			}
			k := c.(*Conn)
			k.client.Transport = refTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method != "GET" || r.Header.Get("secretkey") != "secret" {
					t.Fatal("not authenticated read-only")
				}
				body, code := `{"res":{"id":12}}`, 200
				if strings.HasSuffix(r.URL.Path, "/history") {
					body, code = tc.history, tc.code
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})
			if got := k.Reference(context.Background(), "12", created, nil); got != (ref.Result{Outcome: tc.want}) {
				t.Fatalf("got %+v want %s", got, tc.want)
			}
		})
	}
}

func TestDonetickDefinitive404AndRedirect(t *testing.T) {
	c, _ := New([]byte(`{"url":"https://donetick.invalid","token":"secret"}`))
	k := c.(*Conn)
	for _, tc := range []struct {
		body string
		code int
		want ref.Result
	}{{`{"error":"Chore not found"}`, 404, ref.Result{Outcome: ref.Unknown, Absent: true}}, {`404 page not found`, 404, ref.Result{Outcome: ref.Unknown}}, {`{"error":"Chore not found"}`, 500, ref.Result{Outcome: ref.Unknown}}} {
		k.client.Transport = refTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header)}, nil
		})
		if got := k.Reference(context.Background(), "12", time.Now(), nil); got != tc.want {
			t.Fatalf("404: %+v", got)
		}
	}
	if k.client.CheckRedirect == nil {
		t.Fatal("redirect policy missing")
	}
	to, _ := http.NewRequest("GET", "https://evil.invalid", nil)
	from, _ := http.NewRequest("GET", "https://donetick.invalid", nil)
	if err := k.client.CheckRedirect(to, []*http.Request{from}); err == nil {
		t.Fatal("off-host redirect allowed")
	}
	hits := 0
	k.client.Transport = refTransport(func(r *http.Request) (*http.Response, error) {
		hits++
		if r.URL.Host != "donetick.invalid" {
			t.Fatal("redirect leaked secretkey")
		}
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://evil.invalid/steal"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	if got := k.Reference(context.Background(), "12", time.Now(), nil); got != (ref.Result{Outcome: ref.Unknown}) || hits != 1 {
		t.Fatalf("redirect: %+v after %d requests", got, hits)
	}
}
