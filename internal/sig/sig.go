// Package sig signs and verifies ingest requests with HMAC-SHA256.
//
// The signed message is "<unix seconds>.<body>". Binding the timestamp into the
// MAC lets the receiver refuse anything outside a five-minute window; the
// body's idempotency key makes a replay inside the window a no-op.
package sig

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderTimestamp = "X-Attn-Timestamp"
	HeaderSignature = "X-Attn-Signature"
	// Window is how far a request's timestamp may be from the receiver's clock.
	Window = 5 * time.Minute
)

var (
	ErrMissing      = errors.New("signature headers missing or malformed")
	ErrStale        = errors.New("timestamp outside the replay window")
	ErrBadSignature = errors.New("signature does not match")
)

func mac(secret, body []byte, ts string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ts))
	m.Write([]byte{'.'})
	m.Write(body)
	return m.Sum(nil)
}

// Sign sets the timestamp and signature headers for body.
func Sign(h http.Header, secret, body []byte, now time.Time) {
	ts := strconv.FormatInt(now.Unix(), 10)
	h.Set(HeaderTimestamp, ts)
	h.Set(HeaderSignature, "v1="+hex.EncodeToString(mac(secret, body, ts)))
}

// Verify checks the headers against body and the receiver's clock.
func Verify(h http.Header, secret, body []byte, now time.Time) error {
	ts := h.Get(HeaderTimestamp)
	sigHex := h.Get(HeaderSignature)
	if ts == "" || sigHex == "" {
		return ErrMissing
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return ErrMissing
	}
	// Check the MAC before the clock so a forged timestamp reports as forged.
	got, err := hex.DecodeString(strings.TrimPrefix(sigHex, "v1="))
	if err != nil || !strings.HasPrefix(sigHex, "v1=") || !hmac.Equal(got, mac(secret, body, ts)) {
		return ErrBadSignature
	}
	if d := now.Sub(time.Unix(sec, 0)); d > Window || d < -Window {
		return ErrStale
	}
	return nil
}
