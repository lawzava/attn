package sig

import (
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"
)

var secret = []byte("0123456789abcdef0123456789abcdef")

func TestSignVerify(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"id":"a1"}`)
	h := http.Header{}
	Sign(h, secret, body, now)
	if h.Get(HeaderTimestamp) != "1800000000" {
		t.Fatalf("timestamp header %q", h.Get(HeaderTimestamp))
	}
	if err := Verify(h, secret, body, now.Add(4*time.Minute)); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"id":"a1"}`)
	signed := func() http.Header { h := http.Header{}; Sign(h, secret, body, now); return h }

	cases := map[string]struct {
		h    http.Header
		body []byte
		at   time.Time
		want error
	}{
		"unsigned":       {http.Header{}, body, now, ErrMissing},
		"other body":     {signed(), []byte(`{"id":"a2"}`), now, ErrBadSignature},
		"too old":        {signed(), body, now.Add(5*time.Minute + time.Second), ErrStale},
		"from future":    {signed(), body, now.Add(-5*time.Minute - time.Second), ErrStale},
		"garbage ts":     {func() http.Header { h := signed(); h.Set(HeaderTimestamp, "x"); return h }(), body, now, ErrMissing},
		"garbage sig":    {func() http.Header { h := signed(); h.Set(HeaderSignature, "v1=zz"); return h }(), body, now, ErrBadSignature},
		"no v1 prefix":   {func() http.Header { h := signed(); h.Set(HeaderSignature, h.Get(HeaderSignature)[3:]); return h }(), body, now, ErrBadSignature},
		"ts moved later": {func() http.Header { h := signed(); h.Set(HeaderTimestamp, strconv.Itoa(1_800_000_001)); return h }(), body, now, ErrBadSignature},
	}
	for name, c := range cases {
		if err := Verify(c.h, secret, c.body, c.at); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if err := Verify(signed(), []byte("other-secret-other-secret-other!"), body, now); !errors.Is(err, ErrBadSignature) {
		t.Errorf("wrong secret: %v", err)
	}
}
