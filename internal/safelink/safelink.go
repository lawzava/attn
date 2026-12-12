// Package safelink allowlists the link schemes attn will store or render:
// https, slack and mailto. Anything else becomes the empty string.
package safelink

import (
	"net/url"
	"strings"
)

// MaxLen bounds a stored link.
const MaxLen = 2048

// Clean returns a normalised copy of raw if it is safe to render as a link.
func Clean(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > MaxLen {
		return ""
	}
	for _, r := range raw {
		if r < 0x21 || r == 0x7f {
			return ""
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Host == "" || u.User != nil {
			return ""
		}
	case "slack":
		if u.Host == "" && u.Opaque == "" {
			return ""
		}
	case "mailto":
		if u.Opaque == "" {
			return ""
		}
	default:
		return ""
	}
	u.Scheme = strings.ToLower(u.Scheme)
	return u.String()
}
