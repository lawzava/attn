// Package seal encrypts individual database fields with AES-256-GCM.
//
// The key comes from ATTN_MASTER_KEY and never touches the data volume, so a
// copy of the volume or a backup is unreadable without it. Each value is bound
// to its field name as associated data: a ciphertext copied into another
// column fails to open there.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// version prefixes every ciphertext so the format can change later.
const version = 1

// Sealer encrypts and decrypts field values.
type Sealer struct {
	aead     cipher.AEAD
	indexKey []byte
}

// GenerateKey returns a new random key in the base64 form New accepts.
func GenerateKey() (string, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k), nil
}

// New parses a 32-byte key given as standard base64 or 64 hex digits.
// Errors never include the key.
func New(key string) (*Sealer, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, errors.New("master key is empty")
	}
	var raw []byte
	if b, err := hex.DecodeString(key); err == nil && len(b) == 32 {
		raw = b
	} else if b, err := base64.StdEncoding.DecodeString(key); err == nil {
		raw = b
	} else {
		return nil, errors.New("master key is neither base64 nor hex")
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("master key decodes to %d bytes, want 32", len(raw))
	}
	allZero := true
	for _, c := range raw {
		if c != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return nil, errors.New("master key is all zero bytes")
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	k := hmac.New(sha256.New, raw)
	k.Write([]byte("attn/index-key/v1"))
	return &Sealer{aead: aead, indexKey: k.Sum(nil)}, nil
}

// Index is a domain-separated keyed identity, not an unkeyed content hash.
func (s *Sealer) Index(field, value string) string {
	m := hmac.New(sha256.New, s.indexKey)
	m.Write([]byte(field + "\x00" + value))
	return hex.EncodeToString(m.Sum(nil))
}

// Seal encrypts plaintext for the named field: version || nonce || ciphertext.
func (s *Sealer) Seal(field string, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+len(nonce)+len(plaintext)+s.aead.Overhead())
	out = append(out, version)
	out = append(out, nonce...)
	return s.aead.Seal(out, nonce, plaintext, []byte(field)), nil
}

// Open decrypts a value sealed for the named field.
func (s *Sealer) Open(field string, ct []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(ct) < 1+n+s.aead.Overhead() || ct[0] != version {
		return nil, errors.New("sealed value is malformed")
	}
	pt, err := s.aead.Open(nil, ct[1:1+n], ct[1+n:], []byte(field))
	if err != nil {
		return nil, fmt.Errorf("open %s: authentication failed", field)
	}
	return pt, nil
}

// SealString seals a string; the empty string becomes nil (SQL NULL).
func (s *Sealer) SealString(field, v string) ([]byte, error) {
	if v == "" {
		return nil, nil
	}
	return s.Seal(field, []byte(v))
}

// OpenString opens a value sealed by SealString; nil opens to "".
func (s *Sealer) OpenString(field string, ct []byte) (string, error) {
	if len(ct) == 0 {
		return "", nil
	}
	pt, err := s.Open(field, ct)
	return string(pt), err
}
