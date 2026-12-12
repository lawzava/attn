// Package imapc watches one IMAP folder (mailbox.org INBOX by default).
//
// The folder is opened read-only with EXAMINE and headers are fetched with
// BODY.PEEK, so attn never sets \Seen or changes anything upstream. New mail
// arrives through IDLE; every reconcile interval the connector checks which
// messages behind open items were read or moved and resolves those items.
//
// Object identity is folder/UIDVALIDITY/UID. A thread collapses on its
// References root. Mailing-list mail (List-Id) is dropped unless the sender
// is on the VIP list. Slack notification mail becomes a DM or mention item,
// for workspaces whose own API is blocked.
package imapc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/lawzava/attn/internal/connector"
	"github.com/lawzava/attn/internal/model"
)

// Creds is the account's credentials JSON.
type Creds struct {
	Host     string   `json:"host"`     // host:port, e.g. imap.mailbox.org:993
	Username string   `json:"username"` // full address
	Password string   `json:"password"` // an IMAP-only app password
	Folder   string   `json:"folder"`   // default INBOX
	VIP      []string `json:"vip"`      // addresses, or @domain for a whole domain
	// InsecurePlain allows a plaintext connection to a loopback host (tests).
	InsecurePlain bool `json:"insecure_plain"`
}

// Conn is the IMAP connector.
type Conn struct {
	c              Creds
	reconcileEvery time.Duration
	idleFor        time.Duration
}

// New parses and validates credentials.
func New(raw []byte) (connector.Connector, error) {
	var c Creds
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errors.New("credentials are not valid JSON")
	}
	var missing []string
	for k, v := range map[string]string{"host": c.Host, "username": c.Username, "password": c.Password} {
		if v == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return nil, fmt.Errorf("credentials lack %s", strings.Join(missing, ", "))
	}
	host, _, err := net.SplitHostPort(c.Host)
	if err != nil {
		return nil, errors.New("host must be host:port")
	}
	if c.InsecurePlain {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return nil, errors.New("insecure_plain is only allowed for a loopback host")
		}
	}
	if c.Folder == "" {
		c.Folder = "INBOX"
	}
	for i, v := range c.VIP {
		c.VIP[i] = strings.ToLower(strings.TrimSpace(v))
	}
	return &Conn{c: c, reconcileEvery: 10 * time.Minute, idleFor: 25 * time.Minute}, nil
}

type cursor struct {
	validity uint32
	lastUID  imap.UID
}

func parseCursor(s string) cursor {
	v, u, ok := strings.Cut(s, ":")
	if !ok {
		return cursor{}
	}
	vv, err1 := strconv.ParseUint(v, 10, 32)
	uu, err2 := strconv.ParseUint(u, 10, 32)
	if err1 != nil || err2 != nil {
		return cursor{}
	}
	return cursor{uint32(vv), imap.UID(uu)}
}

func (c cursor) String() string { return fmt.Sprintf("%d:%d", c.validity, c.lastUID) }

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
	wake := make(chan struct{}, 1)
	signal := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	opts := &imapclient.Options{
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{
			Mailbox: func(d *imapclient.UnilateralDataMailbox) {
				if d.NumMessages != nil {
					signal()
				}
			},
			Expunge: func(uint32) { signal() },
			// A FETCH the client cannot match to a command (a flag change, or a
			// response for a message expunged mid-command) must be drained: an
			// unread body literal blocks the client's reader for good.
			Fetch: func(m *imapclient.FetchMessageData) {
				_, _ = m.Collect()
				signal()
			},
		},
	}
	if err := env.Budget.Wait(ctx); err != nil {
		return err
	}
	var c *imapclient.Client
	var err error
	if k.c.InsecurePlain {
		c, err = imapclient.DialInsecure(k.c.Host, opts)
	} else {
		c, err = imapclient.DialTLS(k.c.Host, opts)
	}
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer c.Close()
	// Closing the connection is the only way to interrupt a blocked command.
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()

	if err := c.Login(k.c.Username, k.c.Password).Wait(); err != nil {
		return errors.New("login refused")
	}
	sel, err := c.Select(k.c.Folder, &imap.SelectOptions{ReadOnly: true}).Wait()
	if err != nil {
		return fmt.Errorf("examine %s: %w", k.c.Folder, err)
	}
	cur := parseCursor(env.Account.Cursor)
	if cur.validity != sel.UIDValidity {
		// New or reset mailbox: read it again. Items under the old validity
		// no longer match anything and the reconcile resolves them.
		cur = cursor{validity: sel.UIDValidity}
	}

	lastReconcile := time.Time{}
	for {
		if err := k.fetchNew(ctx, c, env, &cur); err != nil {
			return err
		}
		if time.Since(lastReconcile) >= k.reconcileEvery {
			if err := k.reconcile(ctx, c, env, cur.validity); err != nil {
				return err
			}
			lastReconcile = time.Now()
		}
		env.Sink.OK(ctx)

		idle, err := c.Idle()
		if err != nil {
			return fmt.Errorf("idle: %w", err)
		}
		timer := time.NewTimer(min(k.idleFor, k.reconcileEvery-time.Since(lastReconcile)+time.Millisecond))
		select {
		case <-ctx.Done():
		case <-wake:
		case <-env.Kick:
		case <-timer.C:
		}
		timer.Stop()
		if err := idle.Close(); err != nil && ctx.Err() == nil {
			return fmt.Errorf("end idle: %w", err)
		}
		if err := idle.Wait(); err != nil && ctx.Err() == nil {
			return fmt.Errorf("idle: %w", err)
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

var headerFields = []string{"List-Id", "References", "In-Reply-To"}

// fetchNew reads messages past the cursor and advances it after each commit.
func (k *Conn) fetchNew(ctx context.Context, c *imapclient.Client, env connector.Env, cur *cursor) error {
	if err := env.Budget.Wait(ctx); err != nil {
		return err
	}
	var set imap.UIDSet
	set.AddRange(cur.lastUID+1, 0) // n:* — the server also returns the last message when n is past it
	msgs, err := c.Fetch(set, &imap.FetchOptions{
		UID: true, Flags: true, Envelope: true,
		BodySection: []*imap.FetchItemBodySection{{Specifier: imap.PartSpecifierHeader, HeaderFields: headerFields, Peek: true}},
	}).Collect()
	if err != nil {
		return fmt.Errorf("fetch: %w", err)
	}
	slices.SortFunc(msgs, func(a, b *imapclient.FetchMessageBuffer) int { return int(a.UID) - int(b.UID) })
	for _, m := range msgs {
		if m.UID <= cur.lastUID {
			continue
		}
		o := k.observe(m, cur.validity)
		if _, err := env.Sink.Ingest(ctx, o); err != nil {
			return err
		}
		cur.lastUID = m.UID
		if err := env.Sink.SaveCursor(ctx, cur.String()); err != nil {
			return err
		}
	}
	return nil
}

func (k *Conn) objectID(validity uint32, uid imap.UID) string {
	return fmt.Sprintf("%s/%d/%d", k.c.Folder, validity, uid)
}

func headers(m *imapclient.FetchMessageBuffer) textproto.MIMEHeader {
	for _, s := range m.BodySection {
		h, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(append(s.Bytes, '\r', '\n')))).ReadMIMEHeader()
		if err == nil || len(h) > 0 {
			return h
		}
	}
	return textproto.MIMEHeader{}
}

// firstMsgID returns the first message id in s without angle brackets: the
// envelope gives bare ids, headers give bracketed ones.
func firstMsgID(s string) string {
	if i := strings.IndexByte(s, '<'); i >= 0 {
		if j := strings.IndexByte(s[i:], '>'); j > 0 {
			return strings.TrimSpace(s[i+1 : i+j])
		}
	}
	return strings.Trim(strings.TrimSpace(s), "<>")
}

func (k *Conn) vip(addr string) bool {
	addr = strings.ToLower(addr)
	at := strings.LastIndexByte(addr, '@')
	for _, v := range k.c.VIP {
		if v == addr || (strings.HasPrefix(v, "@") && at >= 0 && addr[at:] == v) {
			return true
		}
	}
	return false
}

// observe turns one message's envelope and headers into an observation.
// Only the subject and the sender's name reach the store; the body is never fetched.
func (k *Conn) observe(m *imapclient.FetchMessageBuffer, validity uint32) model.Observation {
	id := k.objectID(validity, m.UID)
	o := model.Observation{DeliveryID: id, ObjectID: id, SourceState: model.StateNew, Kind: model.KindMail,
		CorrelationKeys: []string{"imap:" + id}}
	env := m.Envelope
	if env == nil {
		env = &imap.Envelope{}
	}
	h := headers(m)
	var from, name string
	if len(env.From) > 0 {
		from, name = env.From[0].Addr(), env.From[0].Name
	}
	o.Actor = name
	if o.Actor == "" {
		o.Actor = from
	}
	o.Summary = env.Subject
	o.MailMessageID = firstMsgID(env.MessageID)
	o.OccurredAt = env.Date

	thread := firstMsgID(h.Get("References"))
	if thread == "" {
		thread = firstMsgID(h.Get("In-Reply-To"))
	}
	if thread == "" && len(env.InReplyTo) > 0 {
		thread = firstMsgID(env.InReplyTo[0])
	}
	if thread == "" {
		thread = firstMsgID(env.MessageID)
	}
	if thread == "" {
		thread = id
	}
	o.OccurrenceKey = "thread/" + thread

	vip := k.vip(from)
	switch {
	case slices.Contains(m.Flags, imap.FlagSeen):
		o.SourceState = model.StateIgnored // read elsewhere before attn saw it
	case h.Get("List-Id") != "" && !vip:
		o.SourceState = model.StateIgnored
	case strings.HasSuffix(strings.ToLower(from), "@slack.com"):
		o.Kind = model.KindDM
		if strings.Contains(strings.ToLower(env.Subject), "mention") {
			o.Kind = model.KindMention
		}
	case vip:
		o.Severity = model.Attention
	}
	return o
}

// reconcile resolves items whose messages were read or left the folder.
func (k *Conn) reconcile(ctx context.Context, c *imapclient.Client, env connector.Env, validity uint32) error {
	open, err := env.Sink.OpenObjects(ctx)
	if err != nil {
		return err
	}
	prefix := fmt.Sprintf("%s/%d/", k.c.Folder, validity)
	if len(open) == 0 {
		return nil
	}
	if err := env.Budget.Wait(ctx); err != nil {
		return err
	}
	all, err := c.UIDSearch(&imap.SearchCriteria{}, nil).Wait()
	if err != nil {
		return fmt.Errorf("search: %w", err)
	}
	unseen, err := c.UIDSearch(&imap.SearchCriteria{NotFlag: []imap.Flag{imap.FlagSeen}}, nil).Wait()
	if err != nil {
		return fmt.Errorf("search unseen: %w", err)
	}
	exists, isUnseen := map[imap.UID]bool{}, map[imap.UID]bool{}
	for _, u := range all.AllUIDs() {
		exists[u] = true
	}
	for _, u := range unseen.AllUIDs() {
		isUnseen[u] = true
	}
	now := time.Now()
	for _, obj := range open {
		state := ""
		if !strings.HasPrefix(obj, prefix) {
			state = model.StateMoved // older UIDVALIDITY: the message is gone as we knew it
		} else {
			n, err := strconv.ParseUint(strings.TrimPrefix(obj, prefix), 10, 32)
			if err != nil {
				continue
			}
			switch uid := imap.UID(n); {
			case !exists[uid]:
				state = model.StateMoved
			case !isUnseen[uid]:
				state = model.StateSeen
			}
		}
		if state == "" {
			continue
		}
		if _, err := env.Sink.Ingest(ctx, model.Observation{
			DeliveryID: fmt.Sprintf("resolve/%s/%s", obj, state), ObjectID: obj,
			OccurrenceKey: "resolve/" + obj, SourceState: state, OccurredAt: now,
			CorrelationKeys: []string{"imap:" + obj},
		}); err != nil {
			return err
		}
	}
	return nil
}

// Check signs in and opens the folder read-only, for the owner UI's "Test".
func Check(ctx context.Context, raw []byte) error {
	c, err := New(raw)
	if err != nil {
		return err
	}
	k := c.(*Conn)
	opts := &imapclient.Options{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, Dialer: &net.Dialer{Timeout: 10 * time.Second}}
	var cl *imapclient.Client
	if k.c.InsecurePlain {
		cl, err = imapclient.DialInsecure(k.c.Host, opts)
	} else {
		cl, err = imapclient.DialTLS(k.c.Host, opts)
	}
	if err != nil {
		return fmt.Errorf("cannot reach %s", k.c.Host)
	}
	defer cl.Close()
	stop := context.AfterFunc(ctx, func() { cl.Close() })
	defer stop()
	if err := cl.Login(k.c.Username, k.c.Password).Wait(); err != nil {
		return errors.New("the server refused the username or password")
	}
	if _, err := cl.Select(k.c.Folder, &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		return fmt.Errorf("folder %q not found", k.c.Folder)
	}
	_ = cl.Logout().Wait()
	return nil
}
