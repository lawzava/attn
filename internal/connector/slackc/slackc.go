// Package slackc watches one Slack workspace through a custom app created in
// that workspace.
//
// Direct and group DMs arrive as user-token events over Socket Mode, so no
// public URL is needed; each envelope is acknowledged only after its
// observation is committed. Mentions come from search.messages every two
// minutes, and the same search for the owner's own messages resolves a
// mention once the owner replied in its thread. A DM conversation collapses
// into one item that the owner's next message in it resolves. After a
// reconnect, DM history since the cursor is backfilled.
package slackc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/slack-go/slack"
	"github.com/slack-go/slack/slackevents"
	"github.com/slack-go/slack/socketmode"

	"github.com/lawzava/attn/internal/connector"
	"github.com/lawzava/attn/internal/model"
)

// Creds is the account's credentials JSON.
type Creds struct {
	AppToken  string `json:"app_token"`  // xapp-, scope connections:write
	UserToken string `json:"user_token"` // xoxp-, user scopes in docs/owner-setup.md
	TeamURL   string `json:"team_url"`   // optional; auth.test supplies it
	APIURL    string `json:"api_url,omitempty"`
}

// Conn is the Slack connector.
type Conn struct {
	c     Creds
	every time.Duration
}

// New parses and validates credentials.
func New(raw []byte) (connector.Connector, error) {
	var c Creds
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errors.New("credentials are not valid JSON")
	}
	if !strings.HasPrefix(c.AppToken, "xapp-") || !strings.HasPrefix(c.UserToken, "xoxp-") {
		return nil, errors.New("need app_token (xapp-...) and user_token (xoxp-...)")
	}
	if c.APIURL != "" {
		u, err := url.Parse(c.APIURL)
		if ip := net.ParseIP(u.Hostname()); err != nil || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("api_url is a test hook for loopback hosts only")
		}
	}
	return &Conn{c: c, every: 2 * time.Minute}, nil
}

type cursor struct {
	DMTS      string `json:"dm_ts,omitempty"`      // newest DM message seen
	MentionTS string `json:"mention_ts,omitempty"` // newest mention seen
	ReplyTS   string `json:"reply_ts,omitempty"`   // newest own message seen by search
}

func tsTime(ts string) time.Time {
	f, err := strconv.ParseFloat(ts, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(0, int64(f*1e9))
}

// newer compares Slack timestamps ("1700000001.000100").
func newer(a, b string) bool {
	fa, _ := strconv.ParseFloat(a, 64)
	fb, _ := strconv.ParseFloat(b, 64)
	return fa > fb
}

type run struct {
	k     *Conn
	env   connector.Env
	api   *slack.Client
	self  string
	team  string
	cur   cursor
	names map[string]string
}

// Run implements connector.Connector. An error after ctx ended is a
// consequence of stopping, not a failure.
func (k *Conn) Run(ctx context.Context, env connector.Env) error {
	err := k.run(ctx, env)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (k *Conn) run(ctx context.Context, env connector.Env) error {
	opts := []slack.Option{slack.OptionAppLevelToken(k.c.AppToken),
		slack.OptionHTTPClient(&http.Client{Timeout: 20 * time.Second})}
	if k.c.APIURL != "" {
		opts = append(opts, slack.OptionAPIURL(k.c.APIURL))
	}
	r := &run{k: k, env: env, api: slack.New(k.c.UserToken, opts...), names: map[string]string{}}
	_ = json.Unmarshal([]byte(env.Account.Cursor), &r.cur)
	if err := env.Budget.Wait(ctx); err != nil {
		return nil
	}
	auth, err := r.api.AuthTestContext(ctx)
	if err != nil {
		return fmt.Errorf("auth.test: %w", err)
	}
	r.self = auth.UserID
	r.team = strings.TrimRight(k.c.TeamURL, "/")
	if r.team == "" {
		r.team = strings.TrimRight(auth.URL, "/")
	}
	if r.cur.MentionTS == "" {
		since := strconv.FormatInt(env.Now().Add(-24*time.Hour).Unix(), 10)
		r.cur.MentionTS, r.cur.ReplyTS = since, since
	}

	sm := socketmode.New(r.api)
	smCtx, stopSM := context.WithCancel(ctx)
	defer stopSM()
	smErr := make(chan error, 1)
	go func() { smErr <- sm.RunContext(smCtx) }()

	t := time.NewTicker(k.every)
	defer t.Stop()
	if err := r.search(ctx); err != nil {
		return err
	}
	connected := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-smErr:
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("socket mode: %w", err)
		case <-t.C:
			if err := r.search(ctx); err != nil {
				return err
			}
			env.Sink.OK(ctx)
		case <-env.Kick:
			if err := r.search(ctx); err != nil {
				return err
			}
		case evt := <-sm.Events:
			switch evt.Type {
			case socketmode.EventTypeConnected:
				connected++
				// The first connection and every reconnect may follow a gap.
				if err := r.backfill(ctx); err != nil {
					return err
				}
				env.Sink.OK(ctx)
			case socketmode.EventTypeInvalidAuth:
				return errors.New("socket mode: app token refused")
			case socketmode.EventTypeEventsAPI:
				if evt.Request == nil {
					continue
				}
				if data, ok := evt.Data.(slackevents.EventsAPIEvent); ok {
					if m, ok := data.InnerEvent.Data.(*slackevents.MessageEvent); ok {
						if err := r.message(ctx, m.Channel, m.ChannelType, m.SubType, m.User, m.Text, m.TimeStamp); err != nil {
							return err // not acknowledged: Slack redelivers
						}
					}
				}
				if err := sm.AckCtx(ctx, evt.Request.EnvelopeID, nil); err != nil && ctx.Err() == nil {
					return fmt.Errorf("ack: %w", err)
				}
			}
		}
	}
}

func (r *run) save(ctx context.Context) error {
	b, _ := json.Marshal(r.cur)
	return r.env.Sink.SaveCursor(ctx, string(b))
}

func (r *run) name(ctx context.Context, user string) string {
	if n, ok := r.names[user]; ok {
		return n
	}
	n := user
	if r.env.Budget.Wait(ctx) == nil {
		if u, err := r.api.GetUserInfoContext(ctx, user); err == nil {
			switch {
			case u.Profile.DisplayName != "":
				n = u.Profile.DisplayName
			case u.RealName != "":
				n = u.RealName
			case u.Name != "":
				n = u.Name
			}
		}
	}
	r.names[user] = n
	return n
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return l
}

func (r *run) archiveLink(channel, ts string) string {
	if r.team == "" {
		return ""
	}
	return r.team + "/archives/" + channel + "/p" + strings.ReplaceAll(ts, ".", "")
}

// message handles one DM or group DM message, live or backfilled.
func (r *run) message(ctx context.Context, channel, chType, subtype, user, text, ts string) error {
	if chType != "im" && chType != "mpim" {
		return nil
	}
	switch subtype {
	case "", "thread_broadcast", "file_share":
	default:
		return nil // edits, deletes, joins: not new attention
	}
	if user == "" || ts == "" {
		return nil
	}
	o := model.Observation{DeliveryID: "msg/" + channel + "/" + ts, ObjectID: channel + "/" + ts,
		OccurrenceKey: "dm/" + channel, OccurredAt: tsTime(ts)}
	if user == r.self {
		o.SourceState = model.StateReplied
	} else {
		o.SourceState, o.Kind = model.StateNew, model.KindDM
		o.Actor, o.Summary, o.Link = r.name(ctx, user), firstLine(text), r.archiveLink(channel, ts)
	}
	if _, err := r.env.Sink.Ingest(ctx, o); err != nil {
		return err
	}
	if newer(ts, r.cur.DMTS) {
		r.cur.DMTS = ts
		return r.save(ctx)
	}
	return nil
}

// backfill replays DM history newer than the cursor. Without a cursor there
// is nothing to catch up on: the connector starts from now.
func (r *run) backfill(ctx context.Context) error {
	if r.cur.DMTS == "" {
		r.cur.DMTS = strconv.FormatInt(r.env.Now().Unix(), 10)
		return r.save(ctx)
	}
	since := r.cur.DMTS
	next := ""
	for {
		if err := r.env.Budget.Wait(ctx); err != nil {
			return nil
		}
		chans, cur, err := r.api.GetConversationsContext(ctx, &slack.GetConversationsParameters{
			Types: []string{"im", "mpim"}, ExcludeArchived: true, Limit: 200, Cursor: next})
		if err != nil {
			return fmt.Errorf("conversations.list: %w", err)
		}
		for _, ch := range chans {
			chType := "im"
			if ch.IsMpIM {
				chType = "mpim"
			}
			if err := r.env.Budget.Wait(ctx); err != nil {
				return nil
			}
			h, err := r.api.GetConversationHistoryContext(ctx, &slack.GetConversationHistoryParameters{
				ChannelID: ch.ID, Oldest: since, Limit: 100})
			if err != nil {
				return fmt.Errorf("conversations.history: %w", err)
			}
			// History is newest first; replay oldest first so replies resolve.
			for i := len(h.Messages) - 1; i >= 0; i-- {
				m := h.Messages[i]
				if !newer(m.Timestamp, since) {
					continue
				}
				if err := r.message(ctx, ch.ID, chType, m.SubType, m.User, m.Text, m.Timestamp); err != nil {
					return err
				}
			}
		}
		if cur == "" {
			return nil
		}
		next = cur
	}
}

// threadOf reads the thread a search result belongs to from its permalink.
func threadOf(m slack.SearchMessage) string {
	if u, err := url.Parse(m.Permalink); err == nil {
		if t := u.Query().Get("thread_ts"); t != "" {
			return t
		}
	}
	return m.Timestamp
}

// search raises new mentions and resolves the ones the owner answered.
func (r *run) search(ctx context.Context) error {
	if err := r.env.Budget.Wait(ctx); err != nil {
		return nil
	}
	params := slack.SearchParameters{Sort: "timestamp", SortDirection: "desc", Count: 50}
	res, err := r.api.SearchMessagesContext(ctx, "<@"+r.self+">", params)
	if err != nil {
		return fmt.Errorf("search.messages: %w", err)
	}
	newest := r.cur.MentionTS
	for i := len(res.Matches) - 1; i >= 0; i-- {
		m := res.Matches[i]
		if !newer(m.Timestamp, r.cur.MentionTS) || m.User == r.self {
			continue
		}
		thread := threadOf(m)
		if _, err := r.env.Sink.Ingest(ctx, model.Observation{
			DeliveryID: "mention/" + m.Channel.ID + "/" + m.Timestamp, ObjectID: m.Channel.ID + "/" + m.Timestamp,
			OccurrenceKey: "thread/" + m.Channel.ID + "/" + thread, OccurredAt: tsTime(m.Timestamp),
			SourceState: model.StateNew, Kind: model.KindMention, Actor: r.name(ctx, m.User),
			Summary: firstLine(m.Text), Link: m.Permalink,
		}); err != nil {
			return err
		}
		if newer(m.Timestamp, newest) {
			newest = m.Timestamp
		}
	}
	r.cur.MentionTS = newest

	if err := r.env.Budget.Wait(ctx); err != nil {
		return nil
	}
	mine, err := r.api.SearchMessagesContext(ctx, "from:<@"+r.self+">", params)
	if err != nil {
		return fmt.Errorf("search.messages: %w", err)
	}
	newest = r.cur.ReplyTS
	for i := len(mine.Matches) - 1; i >= 0; i-- {
		m := mine.Matches[i]
		if !newer(m.Timestamp, r.cur.ReplyTS) {
			continue
		}
		if _, err := r.env.Sink.Ingest(ctx, model.Observation{
			DeliveryID: "reply/" + m.Channel.ID + "/" + m.Timestamp, ObjectID: m.Channel.ID + "/" + m.Timestamp,
			OccurrenceKey: "thread/" + m.Channel.ID + "/" + threadOf(m), OccurredAt: tsTime(m.Timestamp),
			SourceState: model.StateReplied,
		}); err != nil {
			return err
		}
		if newer(m.Timestamp, newest) {
			newest = m.Timestamp
		}
	}
	r.cur.ReplyTS = newest
	return r.save(ctx)
}

// Check validates both tokens, for the owner UI's "Test".
func Check(ctx context.Context, raw []byte) error {
	c, err := New(raw)
	if err != nil {
		return err
	}
	k := c.(*Conn)
	opts := []slack.Option{slack.OptionAppLevelToken(k.c.AppToken), slack.OptionHTTPClient(&http.Client{Timeout: 15 * time.Second})}
	if k.c.APIURL != "" {
		opts = append(opts, slack.OptionAPIURL(k.c.APIURL))
	}
	api := slack.New(k.c.UserToken, opts...)
	if _, err := api.AuthTestContext(ctx); err != nil {
		return errors.New("the user token (xoxp-) was refused by Slack")
	}
	if _, _, err := socketmode.New(api).OpenContext(ctx); err != nil {
		return errors.New("the app token (xapp-) was refused by Slack; check Socket Mode is on and the token has connections:write")
	}
	return nil
}
