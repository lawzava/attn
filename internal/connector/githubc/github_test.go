package githubc

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/lawzava/attn/internal/ref"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGitHubReferenceDoneOpenUnknown(t *testing.T) {
	for _, tc := range []struct {
		body string
		code int
		want ref.Outcome
	}{
		{`{"state":"closed"}`, 200, ref.Done},
		{`{"state":"open"}`, 200, ref.Open},
		{`{"merged":true}`, 200, ref.Unknown},
		{`{"state":"unexpected"}`, 200, ref.Unknown},
		{`not json`, 200, ref.Unknown},
		{`{}`, 404, ref.Unknown},
		{`{}`, 401, ref.Unknown},
		{`{}`, 403, ref.Unknown},
		{`{}`, 429, ref.Unknown},
	} {
		k, err := New([]byte(`{"token":"readonly"}`))
		if err != nil {
			t.Fatal(err)
		}
		k.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" || r.URL.String() != "https://api.github.com/repos/owner/repo/issues/12" || r.Header.Get("Authorization") != "Bearer readonly" {
				t.Fatalf("request: %s %s", r.Method, r.URL)
			}
			return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header)}, nil
		})
		if got := k.Reference(context.Background(), "owner/repo/12", nil); got != tc.want {
			t.Fatalf("%d %s: %s", tc.code, tc.body, got)
		}
	}
	k, _ := New([]byte(`{"token":"readonly"}`))
	k.client.Transport = transport(func(*http.Request) (*http.Response, error) { return nil, errors.New("network") })
	if k.Reference(context.Background(), "owner/repo/12", nil) != ref.Unknown {
		t.Fatal("network was not unknown")
	}
	if _, err := New([]byte(`{}`)); err == nil {
		t.Fatal("missing token accepted")
	}
}
