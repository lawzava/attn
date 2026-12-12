package clientip

import (
	"net/http/httptest"
	"testing"
)

func TestOf(t *testing.T) {
	cases := []struct {
		remote, xff, want string
	}{
		{"203.0.113.9:4444", "", "203.0.113.9"},                      // direct client
		{"203.0.113.9:4444", "198.51.100.1", "203.0.113.9"},          // a public peer cannot claim another IP
		{"10.0.1.5:4444", "198.51.100.7", "198.51.100.7"},            // behind Traefik on the Docker network
		{"10.0.1.5:4444", "192.0.2.4, 198.51.100.7", "198.51.100.7"}, // the proxy's own entry is the rightmost
		{"127.0.0.1:4444", "198.51.100.8", "198.51.100.8"},           // local proxy
		{"10.0.1.5:4444", "", "10.0.1.5"},                            // internal caller, no proxy header
		{"10.0.1.5:4444", "not-an-ip", "10.0.1.5"},                   // garbage header
		{"[2001:db8::1]:4444", "", "2001:db8::1"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := Of(r); got != c.want {
			t.Errorf("remote=%s xff=%q: got %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}
