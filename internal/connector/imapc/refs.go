package imapc

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/lawzava/attn/internal/ref"
)

// Reference examines the watched folder read-only. Seen is deliberately not
// inspected. Absence needs prior attachment-scoped presence before completion.
func Reference(ctx context.Context, raw []byte, locator string, before ref.Before) ref.Result {
	parsed, err := ref.Parse("mail:" + locator)
	if err != nil {
		return ref.Result{Outcome: ref.Unknown}
	}
	conn, err := New(raw)
	if err != nil || !ref.Wait(ctx, before) {
		return ref.Result{Outcome: ref.Unknown}
	}
	k := conn.(*Conn)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var wire net.Conn
	if k.c.InsecurePlain {
		wire, err = dialer.DialContext(ctx, "tcp", k.c.Host)
	} else {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: &tls.Config{MinVersion: tls.VersionTLS12}}
		wire, err = tlsDialer.DialContext(ctx, "tcp", k.c.Host)
	}
	if err != nil {
		return ref.Result{Outcome: ref.Unknown}
	}
	cl := imapclient.New(wire, nil)
	defer cl.Close()
	stop := context.AfterFunc(ctx, func() { cl.Close() })
	defer stop()
	if !ref.Wait(ctx, before) || cl.Login(k.c.Username, k.c.Password).Wait() != nil {
		return ref.Result{Outcome: ref.Unknown}
	}
	if !ref.Wait(ctx, before) {
		return ref.Result{Outcome: ref.Unknown}
	}
	if _, err := cl.Select(k.c.Folder, &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		return ref.Result{Outcome: ref.Unknown}
	}
	if !ref.Wait(ctx, before) {
		return ref.Result{Outcome: ref.Unknown}
	}
	found, err := cl.UIDSearch(&imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "Message-ID", Value: parsed.Locator}}}, nil).Wait()
	if err != nil || ctx.Err() != nil {
		return ref.Result{Outcome: ref.Unknown}
	}
	uids := found.AllUIDs()
	if len(uids) == 0 {
		return ref.Result{Outcome: ref.Unknown, Absent: true}
	}
	// HEADER search is substring-based. Check envelopes for exact identity.
	// Bound pathological duplicate headers instead of fetching unbounded data.
	if len(uids) > 100 || !ref.Wait(ctx, before) {
		return ref.Result{Outcome: ref.Unknown}
	}
	msgs, err := cl.Fetch(imap.UIDSetNum(uids...), &imap.FetchOptions{UID: true, Envelope: true}).Collect()
	if err != nil || len(msgs) != len(uids) || ctx.Err() != nil {
		return ref.Result{Outcome: ref.Unknown}
	}
	for _, m := range msgs {
		if m.Envelope == nil {
			return ref.Result{Outcome: ref.Unknown}
		}
		r, err := ref.Parse("mail:" + firstMsgID(m.Envelope.MessageID))
		if err != nil {
			return ref.Result{Outcome: ref.Unknown}
		}
		if r == parsed {
			return ref.Result{Outcome: ref.Open}
		}
	}
	return ref.Result{Outcome: ref.Unknown, Absent: true}
}
