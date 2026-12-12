// Package donetick polls a self-hosted Donetick for the owner's overdue
// chores over the Docker network.
//
// It uses a read-only user's access token and only ever reads. Donetick's own
// webhook is unsigned, so it reaches attn only as a "refetch now" kick
// (/in/donetick/{token}); the data still comes from this authenticated poll.
// Identity is chore id + due date: completing a chore moves its due date,
// which resolves the item.
package donetick

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/connector"
	"github.com/lawzava/attn/internal/model"
)

// Creds is the account's credentials JSON.
type Creds struct {
	URL        string `json:"url"`         // internal API base, e.g. http://donetick-<uuid>:2021
	Token      string `json:"token"`       // read-only user's access token ("secretkey" header)
	AssigneeID int    `json:"assignee_id"` // the owner's Donetick user id; 0 means every chore
	WebURL     string `json:"web_url"`     // public UI base for links, e.g. https://chores.example.org
}

// Conn is the Donetick connector.
type Conn struct {
	c      Creds
	every  time.Duration
	client *http.Client
}

// New parses and validates credentials.
func New(raw []byte) (connector.Connector, error) {
	var c Creds
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errors.New("credentials are not valid JSON")
	}
	u, err := url.Parse(c.URL)
	if c.URL == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("url must be the Donetick API base, e.g. http://donetick:2021")
	}
	if c.Token == "" {
		return nil, errors.New("credentials lack token")
	}
	c.URL = strings.TrimRight(c.URL, "/")
	c.WebURL = strings.TrimRight(c.WebURL, "/")
	return &Conn{c: c, every: time.Minute, client: &http.Client{Timeout: 15 * time.Second,
		// secretkey is not stripped by net/http on off-host redirects.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

type chore struct {
	ID          int        `json:"id"`
	Name        string     `json:"name"`
	NextDueDate *time.Time `json:"nextDueDate"`
	AssignedTo  *int       `json:"assignedTo"`
}

func (k *Conn) chores(ctx context.Context) ([]chore, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.c.URL+"/api/v1/chores/", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("secretkey", k.c.Token)
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET /api/v1/chores/: %w", errors.Unwrap(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /api/v1/chores/: HTTP %d", resp.StatusCode)
	}
	var wrapped struct {
		Res []chore `json:"res"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 8<<20)).Decode(&wrapped); err != nil {
		return nil, errors.New("GET /api/v1/chores/: unreadable response")
	}
	return wrapped.Res, nil
}

func objectID(id int, due time.Time) string { return fmt.Sprintf("chore/%d/%d", id, due.Unix()) }

// Run implements connector.Connector.
func (k *Conn) Run(ctx context.Context, env connector.Env) error {
	t := time.NewTicker(k.every)
	defer t.Stop()
	for {
		if err := k.sync(ctx, env); err != nil {
			if ctx.Err() != nil {
				return nil // stopped mid-sync; nothing was acknowledged
			}
			return err
		}
		env.Sink.OK(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-env.Kick:
		}
	}
}

func (k *Conn) sync(ctx context.Context, env connector.Env) error {
	if err := env.Budget.Wait(ctx); err != nil {
		return nil
	}
	list, err := k.chores(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	now := env.Now()
	overdue := map[string]bool{}
	for _, c := range list {
		if c.NextDueDate == nil || c.NextDueDate.After(now) {
			continue
		}
		if k.c.AssigneeID != 0 && (c.AssignedTo == nil || *c.AssignedTo != k.c.AssigneeID) {
			continue
		}
		id := objectID(c.ID, *c.NextDueDate)
		overdue[id] = true
		o := model.Observation{DeliveryID: id, ObjectID: id, OccurrenceKey: id, SourceState: model.StateNew,
			Kind: model.KindTaskDue, Summary: c.Name, DueAt: *c.NextDueDate, OccurredAt: *c.NextDueDate}
		if k.c.WebURL != "" {
			o.Link = k.c.WebURL + "/chores/" + strconv.Itoa(c.ID)
		}
		if _, err := env.Sink.Ingest(ctx, o); err != nil {
			return err
		}
	}
	// A chore no longer overdue at that due date was done (or rescheduled).
	open, err := env.Sink.OpenObjects(ctx)
	if err != nil {
		return err
	}
	for _, id := range open {
		if overdue[id] {
			continue
		}
		if _, err := env.Sink.Ingest(ctx, model.Observation{DeliveryID: "done/" + id, ObjectID: id, OccurrenceKey: id,
			SourceState: model.StateDone, OccurredAt: now}); err != nil {
			return err
		}
	}
	return nil
}

// Check lists chores once, for the owner UI's "Test".
func Check(ctx context.Context, raw []byte) error {
	c, err := New(raw)
	if err != nil {
		return err
	}
	_, err = c.(*Conn).chores(ctx)
	return err
}
