package seal

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func testKey(t *testing.T) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
}

func TestRoundTrip(t *testing.T) {
	s, err := New(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	ct, err := s.Seal("observations.summary", []byte("lunch at noon?"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, []byte("lunch")) {
		t.Fatal("ciphertext contains plaintext")
	}
	pt, err := s.Open("observations.summary", ct)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "lunch at noon?" {
		t.Fatalf("got %q", pt)
	}
}

func TestNonceIsFresh(t *testing.T) {
	s, _ := New(testKey(t))
	a, _ := s.Seal("f", []byte("same"))
	b, _ := s.Seal("f", []byte("same"))
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same plaintext are identical")
	}
}

func TestOpenRejectsTamperWrongFieldAndWrongKey(t *testing.T) {
	s, _ := New(testKey(t))
	ct, _ := s.Seal("accounts.creds", []byte("secret"))

	bad := append([]byte(nil), ct...)
	bad[len(bad)-1] ^= 1
	if _, err := s.Open("accounts.creds", bad); err == nil {
		t.Error("tampered ciphertext opened")
	}
	// A value copied into another column must not decrypt there.
	if _, err := s.Open("observations.summary", ct); err == nil {
		t.Error("ciphertext opened under a different field")
	}
	other, _ := New(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32)))
	if _, err := other.Open("accounts.creds", ct); err == nil {
		t.Error("ciphertext opened with another key")
	}
	if _, err := s.Open("accounts.creds", ct[:5]); err == nil {
		t.Error("truncated ciphertext opened")
	}
}

func TestNewRejectsBadKeys(t *testing.T) {
	for _, k := range []string{
		"",
		"short",
		base64.StdEncoding.EncodeToString(make([]byte, 16)),
		base64.StdEncoding.EncodeToString(make([]byte, 32)), // all zero
	} {
		if _, err := New(k); err == nil {
			t.Errorf("key %q accepted", k)
		} else if k != "" && strings.Contains(err.Error(), k) {
			t.Errorf("error echoes the key: %v", err)
		}
	}
}

func TestStringHelpersTreatEmptyAsNull(t *testing.T) {
	s, _ := New(testKey(t))
	ct, err := s.SealString("f", "")
	if err != nil || ct != nil {
		t.Fatalf("empty string sealed to %v, %v", ct, err)
	}
	v, err := s.OpenString("f", nil)
	if err != nil || v != "" {
		t.Fatalf("nil opened to %q, %v", v, err)
	}
}
