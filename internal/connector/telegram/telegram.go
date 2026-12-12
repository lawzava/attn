// Package telegram reads the owner's private Telegram chats through a bot
// attached to their Telegram Business account (Telegram Premium).
//
// The bot long-polls getUpdates. Only business messages from a business
// connection that belongs to owner_id are used; anything else, including
// direct messages to the bot, is dropped. A message the owner sends from
// their own account resolves that chat. The update offset is saved only
// after the observations are committed, so Telegram redelivers on a crash.
package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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
	BotToken string `json:"bot_token"`
	OwnerID  int64  `json:"owner_id"` // the owner's numeric Telegram user id
	APIURL   string `json:"api_url,omitempty"`
}

// Conn is the Telegram connector.
type Conn struct {
	c           Creds
	base        string
	client      *http.Client
	pollTimeout int // seconds of long polling
}

// New parses and validates credentials.
func New(raw []byte) (connector.Connector, error) {
	var c Creds
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errors.New("credentials are not valid JSON")
	}
	if c.BotToken == "" || c.OwnerID == 0 {
		return nil, errors.New("need bot_token and owner_id")
	}
	base := "https://api.telegram.org"
	if c.APIURL != "" {
		u, err := url.Parse(c.APIURL)
		if ip := net.ParseIP(u.Hostname()); err != nil || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("api_url is a test hook for loopback hosts only")
		}
		base = strings.TrimRight(c.APIURL, "/")
	}
	return &Conn{c: c, base: base, client: &http.Client{Timeout: 70 * time.Second}, pollTimeout: 50}, nil
}

type user struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Username  string `json:"username"`
}

type message struct {
	MessageID    int64  `json:"message_id"`
	BusinessConn string `json:"business_connection_id"`
	Date         int64  `json:"date"`
	Text         string `json:"text"`
	Caption      string `json:"caption"`
	From         user   `json:"from"`
	Chat         struct {
		ID       int64  `json:"id"`
		Type     string `json:"type"`
		Username string `json:"username"`
	} `json:"chat"`
}

type update struct {
	UpdateID        int64    `json:"update_id"`
	BusinessMessage *message `json:"business_message"`
}

// call runs one Bot API method. Errors never include the URL, which holds the token.
func (k *Conn) call(ctx context.Context, method string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.base+"/bot"+k.c.BotToken+"/"+method,
		strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("%s: bad request", method)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := k.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%s: request failed", method)
	}
	defer resp.Body.Close()
	var env struct {
		OK          bool            `json:"ok"`
		ErrorCode   int             `json:"error_code"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&env); err != nil {
		return fmt.Errorf("%s: HTTP %d, unreadable response", method, resp.StatusCode)
	}
	if !env.OK {
		return fmt.Errorf("%s: error %d", method, env.ErrorCode)
	}
	return json.Unmarshal(env.Result, out)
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
	offset, _ := strconv.ParseInt(env.Account.Cursor, 10, 64)
	owned := map[string]bool{}
	for {
		if err := env.Budget.Wait(ctx); err != nil {
			return nil
		}
		form := url.Values{"offset": {strconv.FormatInt(offset, 10)}, "timeout": {strconv.Itoa(k.pollTimeout)},
			"allowed_updates": {`["business_message","business_connection"]`}}
		var ups []update
		if err := k.call(ctx, "getUpdates", form, &ups); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		for _, u := range ups {
			if m := u.BusinessMessage; m != nil {
				ok, err := k.ownedBy(ctx, env, owned, m.BusinessConn)
				if err != nil {
					return err
				}
				if ok {
					if err := k.observe(ctx, env, m); err != nil {
						return err
					}
				}
			}
			offset = u.UpdateID + 1
		}
		if len(ups) > 0 {
			if err := env.Sink.SaveCursor(ctx, strconv.FormatInt(offset, 10)); err != nil {
				return err
			}
		}
		env.Sink.OK(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if k.pollTimeout == 0 { // tests poll without long polling
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
}

// ownedBy checks, once per connection, that a business connection belongs to the owner.
func (k *Conn) ownedBy(ctx context.Context, env connector.Env, cache map[string]bool, id string) (bool, error) {
	if id == "" {
		return false, nil
	}
	if ok, seen := cache[id]; seen {
		return ok, nil
	}
	if err := env.Budget.Wait(ctx); err != nil {
		return false, err
	}
	var bc struct {
		User user `json:"user"`
	}
	if err := k.call(ctx, "getBusinessConnection", url.Values{"business_connection_id": {id}}, &bc); err != nil {
		cache[id] = false
		return false, nil
	}
	cache[id] = bc.User.ID == k.c.OwnerID
	return cache[id], nil
}

func (k *Conn) observe(ctx context.Context, env connector.Env, m *message) error {
	chat := strconv.FormatInt(m.Chat.ID, 10)
	id := chat + "/" + strconv.FormatInt(m.MessageID, 10)
	o := model.Observation{DeliveryID: "msg/" + id, ObjectID: id, OccurrenceKey: "chat/" + chat,
		OccurredAt: time.Unix(m.Date, 0)}
	if m.From.ID == k.c.OwnerID {
		o.SourceState = model.StateReplied
	} else {
		text := m.Text
		if text == "" {
			text = m.Caption
		}
		if text == "" {
			text = "(media)"
		}
		line, _, _ := strings.Cut(strings.TrimSpace(text), "\n")
		o.SourceState, o.Kind, o.Summary = model.StateNew, model.KindDM, line
		o.Actor = strings.TrimSpace(m.From.FirstName + " " + m.From.LastName)
		if m.Chat.Username != "" {
			o.Link = "https://t.me/" + m.Chat.Username
		}
	}
	_, err := env.Sink.Ingest(ctx, o)
	return err
}

// Check asks the Bot API who the bot is, for the owner UI's "Test".
func Check(ctx context.Context, raw []byte) error {
	c, err := New(raw)
	if err != nil {
		return err
	}
	var me struct {
		IsBot bool `json:"is_bot"`
	}
	if err := c.(*Conn).call(ctx, "getMe", url.Values{}, &me); err != nil || !me.IsBot {
		return errors.New("the bot token was refused by Telegram")
	}
	return nil
}
