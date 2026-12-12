package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/lawzava/attn/internal/ingest"
	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/pipeline"
	"github.com/lawzava/attn/internal/rules"
	"github.com/lawzava/attn/internal/seal"
	"github.com/lawzava/attn/internal/store"
	"github.com/lawzava/attn/internal/web"
)

func runDemo(ctx context.Context, out io.Writer) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	host := fmt.Sprintf("localhost:%d", ln.Addr().(*net.TCPAddr).Port)
	dir, err := os.MkdirTemp("", "attn-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	key, err := seal.GenerateKey()
	if err != nil {
		return err
	}
	sealer, err := seal.New(key)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(dir, "attn.db"), sealer)
	if err != nil {
		return err
	}
	defer st.Close()
	secret := rand.Text() + rand.Text()
	handler, err := demoHandler(ctx, st, sealer, host, []byte(secret))
	if err != nil {
		return err
	}
	code, err := st.CreateToken(ctx, "demo", store.ScopeEnroll, 15*time.Minute, time.Now())
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, `Local demo: http://%[1]s/enroll
One-time code (15 minutes): %[2]s
Create a passkey for this run. Ctrl+C deletes the inbox; remove the demo
passkey from your password manager afterward. Use sample data only.
No account connections, sharing, external checks or notifications.

Try the temporary app in another terminal from this repo:
ATTN_URL=http://%[1]s ATTN_SECRET=%[3]s go run ./cmd/attn-send app --sender demo --op status --group backup
`, host, code, secret)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: handler, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		defer srv.Close()
		return srv.Shutdown(drain)
	}
}

//go:embed internal/web/templates/layout.html
var demoLayout string

// Demo accounts and links are always empty. Keep the normal session check and
// navigation, but never render the setup forms.
func demoList(title, view, text string) http.Handler {
	page := template.Must(template.New("list").Parse(demoLayout + `
{{template "head" .}}{{template "nav" .}}
<main><h1>{{.Title}}</h1><p>{{.Text}}</p><p>Read-only in this local demo.</p></main>
{{template "foot" .}}`))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = page.Execute(w, map[string]string{"Title": title, "View": view, "Text": text})
	})
}

func demoHandler(ctx context.Context, st *store.Store, sealer *seal.Sealer, host string, secret []byte) (http.Handler, error) {
	p := pipeline.New(st, rules.Policy{Ceilings: map[string]model.Severity{"app:demo": model.Urgent}})
	if err := seedDemo(ctx, p); err != nil {
		return nil, err
	}
	in := ingest.New(ingest.Config{Apps: map[string]ingest.Sender{
		"demo": {Secret: secret, MaxSeverity: model.Urgent},
	}}, p)
	s, err := web.New(web.Config{
		Origin: "http://" + host, RPID: "localhost", Sealer: sealer, PublicIngest: in, Demo: true,
		OwnerRoutes: map[string]http.Handler{
			"GET /demo/sources": demoList("Sources", "sources", "App: demo. No connected accounts."),
			"GET /demo/sharing": demoList("Sharing", "sharing", "No shared calendars or household feeds."),
		},
	}, st)
	if err != nil {
		return nil, err
	}
	owner := s.OwnerHandler()
	mux := http.NewServeMux()
	for _, pattern := range []string{
		"GET /{$}", "GET /static/", "GET /manifest.webmanifest", "GET /login", "GET /enroll",
		"POST /auth/login/begin", "POST /auth/login/finish", "POST /logout",
		"POST /auth/enroll/begin", "POST /auth/enroll/finish", "POST /in/app/demo",
		"POST /items/{id}/ack", "POST /items/{id}/return", "POST /items/{id}/dismiss", "POST /items/{id}/snooze",
	} {
		mux.Handle(pattern, owner)
	}
	for _, path := range []string{"/sources", "/sharing"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			r.URL.Path, r.URL.RawPath = "/demo"+path, ""
			owner.ServeHTTP(w, r)
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Local demo: account setup, sharing and external integrations are disabled. Go back to the inbox.", http.StatusForbidden)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host {
			http.Error(w, "Use the localhost address printed by the demo.", http.StatusForbidden)
			return
		}
		// The demo has no job scheduler. Advance timers on the next visit
		// or delivery, without running backups or contacting any services.
		if r.URL.Path == "/" || r.URL.Path == "/in/app/demo" {
			if err := st.Sweep(r.Context(), time.Now()); err != nil {
				http.Error(w, "Could not update sample items. Try again.", http.StatusServiceUnavailable)
				return
			}
		}
		mux.ServeHTTP(w, r)
	}), nil
}

func seedDemo(ctx context.Context, p *pipeline.Pipeline) error {
	now := time.Now()
	for _, o := range []model.Observation{
		{Source: "app", AccountID: "app:demo", Kind: model.KindCustom, OccurrenceKey: "backup", Severity: model.Urgent, Summary: "Nightly backup failed: archive volume is full"},
		{Source: "slack", AccountID: "slack:studio", Kind: model.KindDM, Actor: "Maya", Summary: "Can you review the launch checklist before lunch?"},
		{Source: "gcal", AccountID: "gcal:work", Kind: model.KindInvite, Summary: "Design review moved to tomorrow", DueAt: now.Add(24 * time.Hour)},
		{Source: "donetick", AccountID: "donetick:home", Kind: model.KindTaskDue, Summary: "Replace the kitchen water filter"},
		{Source: "imap", AccountID: "imap:personal", Kind: model.KindMail, Summary: "Boarding passes for your flight to Lisbon"},
	} {
		o.DeliveryID = "sample"
		res, err := p.Ingest(ctx, o)
		if err != nil {
			return err
		}
		switch o.Kind {
		case model.KindTaskDue:
			err = p.Store.Ack(ctx, res.ItemID, now)
		case model.KindMail:
			err = p.Store.Dismiss(ctx, res.ItemID, now)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
