// Package web serves attn's two listeners.
//
// The internal listener carries /in/* (producers), /v1/household (bearer
// token with scope household:read) and /health. The owner listener carries
// the inbox UI, reached through `tailscale serve`, behind a passkey session.
// Other containers on the Coolify network can reach both listeners, so every
// route that shows or changes data needs a token or a session.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/lawzava/attn/internal/busy"
	"github.com/lawzava/attn/internal/ratelimit"
	"github.com/lawzava/attn/internal/seal"
	"github.com/lawzava/attn/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Config configures both listeners.
type Config struct {
	RPID   string // WebAuthn relying party id, e.g. attn.example.org
	Origin string // the owner UI origin, e.g. https://attn.example.org:9443
	// TailscaleLogin, when set, must equal the Tailscale-User-Login header that
	// `tailscale serve` adds. Defense in depth only: a session is still required.
	TailscaleLogin string
	OwnerName      string
	OwnerCounts    bool
	HouseholdMax   int
	Demo           bool // Label the sample inbox and hide sharing controls.
	// Sealer encrypts the passkey ceremony state the browser carries.
	Sealer *seal.Sealer
	Loc    *time.Location
	Now    func() time.Time
	// Health reports whether sources are fresh and names stale source kinds
	// (never account labels).
	Health func(ctx context.Context) (ok bool, stale []string)
	// Connect maps an account source to its "Connect account" link.
	Connect map[string]string
	// Extra owner routes, mounted behind the session check.
	OwnerRoutes map[string]http.Handler
	// PublicOwnerRoutes skip the session check (OAuth callbacks, which carry
	// their own single-use state). The Tailscale and bearer checks still apply.
	PublicOwnerRoutes map[string]http.Handler
	// SourceTypes drives the guided "Add a source" forms.
	SourceTypes []SourceType
	// Busy returns the owner's busy blocks for the public free/busy page, from
	// the given calendar accounts or, when empty, all of them; nil turns the
	// page off.
	Busy func(ctx context.Context, now time.Time, accounts []string) ([]busy.Block, time.Time, error)
	// BusyKinds lists the account sources that have busy times, offered when
	// a free/busy link is limited to chosen calendars.
	BusyKinds []string
	// PublicIngest, when set, serves /in/* on the owner listener for producers
	// outside the Docker network. It must carry its own HMAC or path-token
	// checks; only the bearer scope check runs in front of it.
	PublicIngest http.Handler
}

// Server holds shared state for both listeners.
type Server struct {
	cfg  Config
	st   *store.Store
	wa   *webauthn.WebAuthn
	tmpl *template.Template

	mu            sync.Mutex
	spent         map[string]time.Time // finished ceremony challenges, until they expire
	instance      string               // random per process; see ceremony.Instance
	revKey        []byte               // random per process; see credsRev
	ceremonyLimit *ratelimit.Limiter
	busyLimit     *ratelimit.Limiter
}

// New validates cfg and builds the server.
func New(cfg Config, st *store.Store) (*Server, error) {
	if cfg.Sealer == nil {
		return nil, errors.New("web: a sealer is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Loc == nil {
		cfg.Loc = time.UTC
	}
	if cfg.HouseholdMax <= 0 {
		cfg.HouseholdMax = 5
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: "attn",
		RPOrigins:     []string{cfg.Origin},
	})
	if err != nil {
		return nil, err
	}
	tmpl, err := template.New("").Funcs(funcs(cfg)).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	// Ceremony starts are unauthenticated: per client, 30 at once, then one every 6 s.
	inst := make([]byte, 16)
	if _, err := rand.Read(inst); err != nil {
		return nil, err
	}
	revKey := make([]byte, 32)
	if _, err := rand.Read(revKey); err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, st: st, wa: wa, tmpl: tmpl, spent: map[string]time.Time{}, instance: hex.EncodeToString(inst), revKey: revKey,
		ceremonyLimit: ratelimit.New(1.0/6, 30), busyLimit: ratelimit.New(0.5, 20)}, nil
}

type ctxKey int

const tokenKey ctxKey = 0

// bearer applies token scopes before routing: a valid household token may
// only reach the household feed; any other bearer is refused.
func (s *Server) bearer(allowed func(*http.Request) bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if h == "" {
			next.ServeHTTP(w, r)
			return
		}
		plain, ok := strings.CutPrefix(h, "Bearer ")
		if !ok {
			jsonError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		tok, err := s.st.LookupToken(r.Context(), strings.TrimSpace(plain), s.cfg.Now())
		if err != nil {
			jsonError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if tok.Scope != store.ScopeHousehold || allowed == nil || !allowed(r) {
			log.Printf("token %d (%s) refused on %s %s", tok.ID, tok.Scope, r.Method, r.URL.Path)
			jsonError(w, http.StatusForbidden, "forbidden")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenKey, tok)))
	})
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// InternalHandler serves /in/*, /v1/household and /health.
func (s *Server) InternalHandler(ingest http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/in/", ingest)
	mux.HandleFunc("GET /v1/household", s.household)
	mux.HandleFunc("GET /health", s.health)
	allowed := func(r *http.Request) bool { return r.Method == http.MethodGet && r.URL.Path == "/v1/household" }
	return s.bearer(allowed, mux)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.st.Ping(ctx); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"error"}` + "\n"))
		return
	}
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
	"manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// OwnerHandler serves the inbox UI.
func (s *Server) OwnerHandler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /manifest.webmanifest", s.manifest)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("GET /enroll", s.enrollPage)
	mux.HandleFunc("POST /auth/login/begin", s.loginBegin)
	mux.HandleFunc("POST /auth/login/finish", s.loginFinish)
	mux.HandleFunc("POST /auth/enroll/begin", s.enrollBegin)
	mux.HandleFunc("POST /auth/enroll/finish", s.enrollFinish)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /busy/{token}", s.busyPage)
	mux.HandleFunc("GET /busy/{token}/calendar.ics", s.busyFeed)

	mux.Handle("GET /{$}", s.session(http.HandlerFunc(s.inbox)))
	mux.Handle("GET /sources", s.session(http.HandlerFunc(s.sources)))
	mux.Handle("POST /items/{id}/{action}", s.session(http.HandlerFunc(s.itemAction)))
	mux.Handle("POST /sources/{id}/{action}", s.session(http.HandlerFunc(s.sourceAction)))
	mux.Handle("POST /sources/creds", s.session(http.HandlerFunc(s.setCreds)))
	mux.Handle("GET /sources/new", s.session(http.HandlerFunc(s.sourceNewForm)))
	mux.Handle("POST /sources/new", s.session(http.HandlerFunc(s.sourceSave)))
	mux.Handle("GET /sources/edit", s.session(http.HandlerFunc(s.sourceEditForm)))
	mux.Handle("POST /sources/edit", s.session(http.HandlerFunc(s.sourceSave)))
	mux.Handle("POST /sources/purge", s.session(http.HandlerFunc(s.sourcePurge)))
	mux.Handle("GET /sharing", s.session(http.HandlerFunc(s.sharing)))
	mux.Handle("POST /sharing/create", s.session(http.HandlerFunc(s.sharingCreate)))
	mux.Handle("POST /sharing/{id}/revoke", s.session(http.HandlerFunc(s.sharingRevoke)))
	for pattern, h := range s.cfg.OwnerRoutes {
		mux.Handle(pattern, s.session(h))
	}
	for pattern, h := range s.cfg.PublicOwnerRoutes {
		mux.Handle(pattern, h)
	}

	var ui http.Handler = mux
	ui = s.sameOrigin(ui)
	ui = s.tailscale(ui)
	ui = s.bearer(nil, ui)
	if s.cfg.PublicIngest == nil {
		return securityHeaders(ui)
	}
	// Producers post without an Origin or a session; their requests skip the
	// UI chain and are authenticated by the ingest handler itself.
	ingest := s.bearer(nil, s.cfg.PublicIngest)
	return securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/in/") {
			ingest.ServeHTTP(w, r)
			return
		}
		ui.ServeHTTP(w, r)
	}))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", csp)
		hd.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: under no-referrer browsers send
		// "Origin: null" on form posts. Other sites still get no referrer.
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		// The owner listener is only ever served over HTTPS (Traefik or tailscale serve).
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		hd.Set("X-Robots-Tag", "noindex, nofollow")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			hd.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// tailscale requires the owner's Tailscale login when one is configured.
func (s *Server) tailscale(next http.Handler) http.Handler {
	if s.cfg.TailscaleLogin == "" {
		return next
	}
	want := []byte(strings.ToLower(s.cfg.TailscaleLogin))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := []byte(strings.ToLower(r.Header.Get("Tailscale-User-Login")))
		if subtle.ConstantTimeCompare(got, want) != 1 {
			log.Printf("owner listener: refused %s %s: tailscale login mismatch", r.Method, r.URL.Path)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin refuses state-changing requests not sent by the owner UI itself.
// The session cookie is SameSite=Strict as well; this is the second lock.
func (s *Server) sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !s.sameOriginRequest(r) {
				http.Error(w, "Forbidden: cross-origin request", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// session requires a live owner session.
func (s *Server) session(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err == nil {
			if tok, err := s.st.LookupToken(r.Context(), c.Value, s.cfg.Now()); err == nil && tok.Scope == store.ScopeSession {
				next.ServeHTTP(w, r)
				return
			}
		}
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusUnauthorized)
			s.render(w, "login.html", map[string]any{"Title": "Sign in"})
			return
		}
		jsonError(w, http.StatusUnauthorized, "sign in first")
	})
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

func (s *Server) manifest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/manifest+json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"name": "attn", "short_name": "attn", "start_url": "/", "scope": "/", "display": "standalone",
		"background_color": "#f8f7f1", "theme_color": "#f8f7f1",
		"icons": []map[string]string{{"src": "/static/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"}},
	})
}

var errNoCeremony = errors.New("no ceremony in progress")

// sameOriginRequest accepts the exact owner origin, or, when the browser
// sends no usable Origin ("null" or absent), Sec-Fetch-Site: same-origin,
// a header pages cannot set.
func (s *Server) sameOriginRequest(r *http.Request) bool {
	switch o := r.Header.Get("Origin"); o {
	case "", "null":
		return r.Header.Get("Sec-Fetch-Site") == "same-origin"
	default:
		return strings.EqualFold(o, s.cfg.Origin)
	}
}
