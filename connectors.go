package main

import (
	"context"
	"net/http"
	"time"

	"github.com/lawzava/attn/internal/busy"
	"github.com/lawzava/attn/internal/connector"
	"github.com/lawzava/attn/internal/connector/caldav"
	"github.com/lawzava/attn/internal/connector/donetick"
	"github.com/lawzava/attn/internal/connector/gcal"
	"github.com/lawzava/attn/internal/connector/icsfeed"
	"github.com/lawzava/attn/internal/connector/imapc"
	"github.com/lawzava/attn/internal/connector/slackc"
	"github.com/lawzava/attn/internal/connector/telegram"
	"github.com/lawzava/attn/internal/notify"
	"github.com/lawzava/attn/internal/store"
)

// factories maps an account's source to its connector. Every account starts
// disabled; the owner enables each one.
func factories(cfg *Config) map[string]connector.Factory {
	return map[string]connector.Factory{
		"imap":     imapc.New,
		"donetick": donetick.New,
		"gcal":     gcal.Factory(cfg.Loc),
		"slack":    slackc.New,
		"telegram": telegram.New,
		"caldav":   caldav.Factory(cfg.Loc),
		"ics":      icsfeed.Factory(cfg.Loc),
	}
}

// ownerRoutes holds the owner-UI routes connectors need.
type ownerRoutes struct {
	session map[string]http.Handler // behind the passkey session
	public  map[string]http.Handler // OAuth callbacks: their own single-use state
	connect map[string]string       // source -> "Connect account" link
}

func connectorRoutes(cfg *Config, st *store.Store) ownerRoutes {
	g := gcal.NewConnect(st, cfg.Origin)
	return ownerRoutes{
		session: map[string]http.Handler{"GET /oauth/google/start": http.HandlerFunc(g.Start)},
		public:  map[string]http.Handler{"GET " + gcal.CallbackPath: http.HandlerFunc(g.Callback)},
		connect: map[string]string{"gcal": "/oauth/google/start"},
	}
}

func newNtfy(url, token, origin string) *notify.Ntfy { return notify.NewNtfy(url, token, origin) }

// busyKinds maps the account sources that have busy times to their reader.
var busyKinds = map[string]func(context.Context, []byte, *time.Location, time.Time, time.Time) ([]busy.Block, error){
	"gcal": gcal.Busy, "caldav": caldav.Busy, "ics": icsfeed.Busy,
}

// busySources lists one free/busy source per enabled calendar account.
func busySources(cfg *Config, st *store.Store) func(context.Context) ([]busy.Source, error) {
	return func(ctx context.Context) ([]busy.Source, error) {
		accounts, err := st.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		var out []busy.Source
		for _, a := range accounts {
			busyOf := busyKinds[a.Source]
			if busyOf == nil || !a.Enabled {
				continue
			}
			creds, err := st.Creds(ctx, a.ID)
			if err != nil {
				return nil, err
			}
			out = append(out, busy.Source{Account: a.ID, Busy: func(ctx context.Context, from, to time.Time) ([]busy.Block, error) {
				return busyOf(ctx, creds, cfg.Loc, from, to)
			}})
		}
		return out, nil
	}
}
