// Package githubc reads GitHub issue and pull request state for references.
// It never polls content or creates native inbox items.
package githubc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/ref"
)

type Creds struct {
	Token string `json:"token"`
}
type Conn struct {
	c      Creds
	client *http.Client
}

func New(raw []byte) (*Conn, error) {
	var c Creds
	if json.Unmarshal(raw, &c) != nil || strings.TrimSpace(c.Token) == "" {
		return nil, errors.New("credentials need a read-only GitHub token")
	}
	return &Conn{c: c, client: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (k *Conn) get(ctx context.Context, path string, before ref.Before) ([]byte, bool) {
	if !ref.Wait(ctx, before) {
		return nil, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com"+path, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("Authorization", "Bearer "+k.c.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	return b, err == nil && len(b) <= 1<<20 && ctx.Err() == nil
}

func (k *Conn) Reference(ctx context.Context, locator string, before ref.Before) ref.Outcome {
	r, err := ref.Parse("github:" + locator)
	if err != nil {
		return ref.Unknown
	}
	parts := strings.Split(r.Locator, "/")
	// The issues API includes pull requests. A merged PR is always closed.
	b, ok := k.get(ctx, "/repos/"+parts[0]+"/"+parts[1]+"/issues/"+parts[2], before)
	if !ok {
		return ref.Unknown
	}
	var issue struct {
		State string `json:"state"`
	}
	if json.Unmarshal(b, &issue) != nil {
		return ref.Unknown
	}
	switch issue.State {
	case "closed":
		return ref.Done
	case "open":
		return ref.Open
	default:
		return ref.Unknown
	}
}

// Check tests token access without reading repository content.
func Check(ctx context.Context, raw []byte) error {
	k, err := New(raw)
	if err != nil {
		return err
	}
	b, ok := k.get(ctx, "/user", nil)
	var u struct {
		ID int64 `json:"id"`
	}
	if !ok || json.Unmarshal(b, &u) != nil || u.ID == 0 {
		return errors.New("GitHub token check failed")
	}
	return nil
}
