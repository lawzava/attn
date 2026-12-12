// Command server is attn: one private inbox of everything that needs the
// owner's attention. See README.md for the architecture and docs/ for setup.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/lawzava/attn/internal/busy"
	"github.com/lawzava/attn/internal/connector"
	"github.com/lawzava/attn/internal/ingest"
	"github.com/lawzava/attn/internal/pipeline"
	"github.com/lawzava/attn/internal/refcheck"
	"github.com/lawzava/attn/internal/rules"
	"github.com/lawzava/attn/internal/store"
	"github.com/lawzava/attn/internal/web"
)

const usage = `attn server

Usage:
  server                         run the service
  server demo                    try a disposable inbox on localhost (no configuration)
  server -health                 probe /health (the image's HEALTHCHECK)
  server enroll                  print a one-time passkey enrollment code (15 min)
  server creds set <account>     read credentials JSON from stdin, e.g. imap:mailbox
  server accounts [list]         list accounts and their status
  server accounts enable|disable <account>
  server purge --account <account>
                                 delete an account, its credentials, observations and items
  server token create --principal <name> [--scope household:read]
                                 print a new bearer token once
  server token list | token revoke <id>
  server sessions revoke         sign out every owner session
  server passkeys reset          remove every passkey and session (a lost device)
  server backup [--to <path>]    write a VACUUM INTO copy now
  server verify-backup <path>    open a backup with ATTN_MASTER_KEY and decrypt every field
`

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "demo" {
		if len(args) != 1 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := runDemo(ctx, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(args) == 1 && (args[0] == "-health" || args[0] == "--health") {
		os.Exit(healthProbe())
	}
	if len(args) == 0 || args[0] == "serve" {
		cfg, err := loadConfig(os.Getenv, true)
		if err != nil {
			log.Fatalf("Invalid configuration:\n%v", err)
		}
		if err := serve(cfg); err != nil {
			log.Fatal(err)
		}
		return
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Print(usage)
		return
	}
	cfg, err := loadConfig(os.Getenv, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Invalid configuration:\n%v\n", err)
		os.Exit(2)
	}
	if err := tool(cfg, args, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func dbPath(cfg *Config) string { return filepath.Join(cfg.DataDir, "attn.db") }

func backupPath(cfg *Config) string { return filepath.Join(cfg.DataDir, "backup", "attn.db") }

func healthProbe() int {
	port := 8080
	if v, err := strconv.Atoi(os.Getenv("ATTN_INTERNAL_PORT")); err == nil {
		port = v
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/health", port))
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

// app is the wired service, shared by serve and the integration tests.
type app struct {
	st       *store.Store
	p        *pipeline.Pipeline
	sup      *connector.Supervisor
	refs     *refcheck.Service
	web      *web.Server
	internal http.Handler
	owner    http.Handler
}

func newApp(cfg *Config, st *store.Store) (*app, error) {
	ceilings := ingest.Ceilings(cfg.Senders)
	for name, app := range cfg.Apps {
		ceilings["app:"+name] = app.MaxSeverity
	}
	p := pipeline.New(st, rules.Policy{Ceilings: ceilings})
	p.ScorerMode = cfg.Scorer
	if cfg.NtfyURL != "" {
		p.Notifier = newNtfy(cfg.NtfyURL, cfg.NtfyToken, cfg.Origin)
	}
	a := &app{st: st, p: p}
	a.refs = refcheck.New(st, p)
	a.sup = connector.New(st, p, factories(cfg))
	in := ingest.New(ingest.Config{
		Apps:      cfg.Apps,
		VPSSecret: cfg.VPSSecret, VPSAccount: cfg.VPSAccount, Senders: cfg.Senders,
		CoolifyToken: cfg.CoolifyToken, CoolifyAccount: cfg.CoolifyAccount, DonetickToken: cfg.DonetickToken,
		OnDonetick:   func() { a.sup.Kick("donetick") },
		SignalSecret: cfg.SignalSecret,
	}, p)
	var public http.Handler
	if len(cfg.PublicIngest) > 0 {
		public = publicIngest(in, cfg.PublicIngest)
	}
	busySvc := &busy.Service{TTL: 5 * time.Minute, MaxStale: time.Hour, Horizon: 14 * 24 * time.Hour, Sources: busySources(cfg, st)}
	routes := connectorRoutes(cfg, st)
	w, err := web.New(web.Config{
		RPID: cfg.RPID, Origin: cfg.Origin, TailscaleLogin: cfg.TailscaleLogin,
		OwnerName: cfg.OwnerName, OwnerCounts: cfg.OwnerCounts, HouseholdMax: cfg.HouseholdMax,
		Loc: cfg.Loc, Sealer: cfg.Sealer, Health: a.sup.Health, Connect: routes.connect, OwnerRoutes: routes.session,
		PublicOwnerRoutes: routes.public, PublicIngest: public, Busy: busySvc.Blocks, BusyKinds: slices.Collect(maps.Keys(busyKinds)),
		SourceTypes: sourceTypes(cfg),
	}, st)
	if err != nil {
		return nil, err
	}
	a.web = w
	a.internal = w.InternalHandler(in)
	a.owner = w.OwnerHandler()
	return a, nil
}

func serve(cfg *Config) error {
	st, err := store.Open(dbPath(cfg), cfg.Sealer)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer st.Close()
	a, err := newApp(cfg, st)
	if err != nil {
		return err
	}
	servers := []*http.Server{
		{Addr: ":" + strconv.Itoa(cfg.InternalPort), Handler: a.internal},
		{Addr: ":" + strconv.Itoa(cfg.OwnerPort), Handler: a.owner},
	}
	for _, s := range servers {
		s.ReadHeaderTimeout = 5 * time.Second
		s.ReadTimeout = 15 * time.Second
		s.WriteTimeout = 30 * time.Second
		s.IdleTimeout = 60 * time.Second
		s.MaxHeaderBytes = 32 << 10
		go func() {
			log.Printf("listening on %s", s.Addr)
			if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("listener %s: %v", s.Addr, err)
			}
		}()
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 3)
	go func() { a.sup.Run(ctx); done <- struct{}{} }()
	go func() { schedule(ctx, cfg, st, a.p); done <- struct{}{} }()
	go func() { a.refs.Run(ctx, cfg.RefCheckEvery); done <- struct{}{} }()
	if len(cfg.Senders) > 0 {
		names := make([]string, 0, len(cfg.Senders))
		for n := range cfg.Senders {
			names = append(names, n)
		}
		log.Printf("webhook senders: %s", strings.Join(names, ", "))
	}

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("shutting down")
	// Stop accepting requests first and let in-flight ingests commit, so a
	// redeploy loses nothing a sender was told was stored.
	shutdownCtx, stop := context.WithTimeout(context.Background(), 8*time.Second)
	defer stop()
	for _, s := range servers {
		if err := s.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown %s: %v", s.Addr, err)
		}
	}
	cancel()
	<-done
	<-done
	<-done
	a.p.Wait()
	log.Println("stopped")
	return nil
}

// schedule runs the periodic jobs: snooze wake-ups and expiry every minute,
// missed heartbeats every minute, retention hourly, the backup daily.
func schedule(ctx context.Context, cfg *Config, st *store.Store, p *pipeline.Pipeline) {
	safe := func(name string, f func() error) {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("%s: panic: %v", name, r)
			}
		}()
		if err := f(); err != nil {
			log.Printf("%s: %v", name, err)
		}
	}
	lastBackup := ""
	if info, err := os.Stat(backupPath(cfg)); err == nil {
		lastBackup = info.ModTime().In(cfg.Loc).Format("2006-01-02")
	}
	lastRetain := time.Time{}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		now := time.Now()
		safe("sweep", func() error { return st.Sweep(ctx, now) })
		safe("heartbeats", func() error { return p.CheckHeartbeats(ctx, cfg.Heartbeats, now) })
		if now.Sub(lastRetain) >= time.Hour {
			lastRetain = now
			safe("retention", func() error { return st.Retain(ctx, now) })
		}
		if due, day := backupDue(now.In(cfg.Loc), cfg.BackupHour, cfg.BackupMinute, lastBackup); due {
			safe("backup", func() error {
				if err := st.Backup(ctx, backupPath(cfg)); err != nil {
					return err
				}
				lastBackup = day
				log.Printf("backup: wrote %s", backupPath(cfg))
				return nil
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// backupDue reports whether today's backup is due: past HH:MM local time and
// not yet written today. A process that starts after HH:MM writes it at once.
func backupDue(local time.Time, hour, minute int, lastDay string) (bool, string) {
	day := local.Format("2006-01-02")
	at := time.Date(local.Year(), local.Month(), local.Day(), hour, minute, 0, 0, local.Location())
	return !local.Before(at) && lastDay != day, day
}

// tool runs a maintenance subcommand against the database.
func tool(cfg *Config, args []string, stdin io.Reader, stdout io.Writer) error {
	st, err := store.Open(dbPath(cfg), cfg.Sealer)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer st.Close()
	ctx, now := context.Background(), time.Now()
	out := func(format string, a ...any) { fmt.Fprintf(stdout, format+"\n", a...) }

	switch args[0] {
	case "enroll":
		code, err := st.CreateToken(ctx, "owner", store.ScopeEnroll, 15*time.Minute, now)
		if err != nil {
			return err
		}
		origin := os.Getenv("ATTN_ORIGIN")
		out("Enrollment code (valid 15 minutes, works once):\n\n  %s\n", code)
		if origin != "" {
			out("Open %s/enroll on the device that should hold the passkey.", strings.TrimRight(origin, "/"))
		}
		return nil

	case "creds":
		if len(args) != 3 || args[1] != "set" {
			return errors.New("usage: creds set <account>")
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, 64<<10+1))
		if err != nil {
			return err
		}
		if len(raw) > 64<<10 {
			return errors.New("credentials over 64 KB")
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return errors.New("stdin is not a JSON object")
		}
		if err := st.SetCreds(ctx, args[2], raw); err != nil {
			return err
		}
		a, _ := st.Account(ctx, args[2])
		state := "disabled; enable it in the owner UI or with: server accounts enable " + a.ID
		if a.Enabled {
			state = "enabled; the connector restarts within a minute"
		}
		out("Stored %d bytes of credentials for %s, encrypted. The account is %s.", len(raw), a.ID, state)
		return nil

	case "accounts":
		if len(args) == 1 || args[1] == "list" {
			list, err := st.Accounts(ctx)
			if err != nil {
				return err
			}
			for _, a := range list {
				last := "never"
				if !a.LastOK.IsZero() {
					last = a.LastOK.In(cfg.Loc).Format(time.RFC3339)
				}
				out("%-28s enabled=%-5t creds=%-5t last_ok=%s %s", a.ID, a.Enabled, a.HasCreds, last, a.LastError)
			}
			return nil
		}
		if len(args) != 3 || (args[1] != "enable" && args[1] != "disable") {
			return errors.New("usage: accounts enable|disable <account>")
		}
		if err := st.SetEnabled(ctx, args[2], args[1] == "enable"); err != nil {
			return err
		}
		out("%s %sd.", args[2], args[1])
		return nil

	case "purge":
		fs := flag.NewFlagSet("purge", flag.ContinueOnError)
		account := fs.String("account", "", "account id to purge")
		if err := fs.Parse(args[1:]); err != nil || *account == "" {
			return errors.New("usage: purge --account <account>")
		}
		n, err := st.PurgeAccount(ctx, *account, now)
		if err != nil {
			return err
		}
		out("Purged %s: %d observations, %d items, credentials and cursor.", *account, n.Observations, n.Items)
		return nil

	case "token":
		if len(args) < 2 {
			return errors.New("usage: token create|list|revoke")
		}
		switch args[1] {
		case "create":
			fs := flag.NewFlagSet("token create", flag.ContinueOnError)
			principal := fs.String("principal", "", "who holds the token, e.g. household-display")
			scope := fs.String("scope", store.ScopeHousehold, "token scope")
			if err := fs.Parse(args[2:]); err != nil || *principal == "" {
				return errors.New("usage: token create --principal <name> [--scope household:read]")
			}
			if *scope != store.ScopeHousehold {
				return fmt.Errorf("only scope %s can be issued as a bearer token", store.ScopeHousehold)
			}
			tok, err := st.CreateToken(ctx, *principal, *scope, 0, now)
			if err != nil {
				return err
			}
			fmt.Fprintln(stdout, tok)
			return nil
		case "list":
			list, err := st.ListTokens(ctx, now)
			if err != nil {
				return err
			}
			for _, t := range list {
				out("%d\t%s\t%s", t.ID, t.Principal, t.Scope)
			}
			return nil
		case "revoke":
			if len(args) != 3 {
				return errors.New("usage: token revoke <id>")
			}
			id, err := strconv.ParseInt(args[2], 10, 64)
			if err != nil {
				return err
			}
			if err := st.RevokeToken(ctx, id); err != nil {
				return err
			}
			out("Token %d revoked.", id)
			return nil
		}
		return errors.New("usage: token create|list|revoke")

	case "passkeys":
		if len(args) != 2 || args[1] != "reset" {
			return errors.New("usage: passkeys reset")
		}
		pk, err := st.Passkeys(ctx)
		if err != nil {
			return err
		}
		if err := st.DeletePasskeys(ctx); err != nil {
			return err
		}
		n, err := st.RevokeScope(ctx, store.ScopeSession)
		if err != nil {
			return err
		}
		out("Removed %d passkeys and %d sessions. Enroll again with: server enroll", len(pk), n)
		return nil

	case "sessions":
		if len(args) != 2 || args[1] != "revoke" {
			return errors.New("usage: sessions revoke")
		}
		n, err := st.RevokeScope(ctx, store.ScopeSession)
		if err != nil {
			return err
		}
		out("Revoked %d sessions.", n)
		return nil

	case "backup":
		fs := flag.NewFlagSet("backup", flag.ContinueOnError)
		to := fs.String("to", backupPath(cfg), "destination file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if err := st.Backup(ctx, *to); err != nil {
			return err
		}
		out("Wrote %s.", *to)
		return nil

	case "verify-backup":
		if len(args) != 2 {
			return errors.New("usage: verify-backup <path>")
		}
		return verifyBackup(ctx, cfg, args[1], out)
	}
	return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
}

// verifyBackup opens a backup copy and decrypts every sealed field, proving
// the copy and ATTN_MASTER_KEY together restore the service.
func verifyBackup(ctx context.Context, cfg *Config, path string, out func(string, ...any)) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	// Work on a copy: opening runs migrations, and the backup must stay as written.
	tmp, err := os.CreateTemp("", "attn-verify-*.db")
	if err != nil {
		return err
	}
	tmp.Close()
	defer os.Remove(tmp.Name())
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmp.Name(), src, 0o600); err != nil {
		return err
	}
	st, err := store.Open(tmp.Name(), cfg.Sealer)
	if err != nil {
		return fmt.Errorf("open backup: %w", err)
	}
	defer st.Close()
	n, err := st.VerifyAll(ctx)
	if err != nil {
		return fmt.Errorf("backup does not decrypt with this ATTN_MASTER_KEY: %w", err)
	}
	out("Backup OK: %d items, %d accounts, %d passkeys; every sealed field decrypted.", n.Items, n.Accounts, n.Passkeys)
	return nil
}

// publicIngest serves only the listed /in/ endpoints; the rest are 404 on
// the public listener and stay reachable on the internal one.
func publicIngest(in http.Handler, allowed []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, p := range allowed {
			prefix := "/in/" + p
			if r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/") {
				in.ServeHTTP(w, r)
				return
			}
		}
		http.NotFound(w, r)
	})
}
