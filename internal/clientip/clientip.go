// Package clientip finds the address a request came from, for rate limits.
package clientip

import (
	"net"
	"net/http"
	"strings"
)

// Of returns the client address. X-Forwarded-For is trusted only when the
// direct peer is private or loopback, i.e. Traefik on the Docker network, and
// only its rightmost entry: the one that proxy appended itself.
func Of(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer == nil || !(peer.IsPrivate() || peer.IsLoopback()) {
		return host
	}
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return host
	}
	parts := strings.Split(xff, ",")
	last := strings.TrimSpace(parts[len(parts)-1])
	if ip := net.ParseIP(last); ip != nil {
		return ip.String()
	}
	return host
}
