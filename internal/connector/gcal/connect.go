package gcal

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

// CredStore is the part of the store the connect flow needs.
type CredStore interface {
	Creds(ctx context.Context, id string) ([]byte, error)
	SetCreds(ctx context.Context, id string, creds []byte) error
	// ReplaceCreds writes only if the stored credentials still equal expected.
	ReplaceCreds(ctx context.Context, id string, expected, creds []byte) error
}

// Connect runs the OAuth consent flow from the owner UI and stores the
// refresh token, sealed, in the account's credentials. The client id and
// secret must already be there (Sources page or `creds set`).
//
// Start sits behind the owner session. Callback cannot: Google's redirect
// is a cross-site navigation, which drops the SameSite=Strict session cookie.
// It is bound instead to a single-use state created by Start (10 minutes)
// and to a PKCE verifier that never leaves attn.
type Connect struct {
	st     CredStore
	origin string

	mu     sync.Mutex
	states map[string]pending
}

type pending struct {
	account  string
	verifier string
	expires  time.Time
}

// CallbackPath is where Google sends the owner back.
const CallbackPath = "/oauth/google/callback"

// NewConnect returns the flow for an owner UI served at origin.
func NewConnect(st CredStore, origin string) *Connect {
	return &Connect{st: st, origin: strings.TrimRight(origin, "/"), states: map[string]pending{}}
}

func (c *Connect) back(w http.ResponseWriter, r *http.Request, msg string, failed bool) {
	q := url.Values{"msg": {msg}}
	if failed {
		q.Set("err", "1")
	}
	http.Redirect(w, r, "/sources?"+q.Encode(), http.StatusSeeOther)
}

// Start redirects to Google's consent screen for ?account=gcal:<label>.
func (c *Connect) Start(w http.ResponseWriter, r *http.Request) {
	account := r.URL.Query().Get("account")
	if !strings.HasPrefix(account, "gcal:") {
		c.back(w, r, "Connect works for gcal: accounts", true)
		return
	}
	raw, err := c.st.Creds(r.Context(), account)
	if err != nil || len(raw) == 0 {
		c.back(w, r, "Save the OAuth client id and secret for "+account+" first", true)
		return
	}
	creds, err := ParseCreds(raw)
	if err != nil {
		c.back(w, r, account+": "+err.Error(), true)
		return
	}
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	state := base64.RawURLEncoding.EncodeToString(b)
	verifier := oauth2.GenerateVerifier()
	now := time.Now()
	c.mu.Lock()
	for k, p := range c.states {
		if now.After(p.expires) {
			delete(c.states, k)
		}
	}
	c.states[state] = pending{account: account, verifier: verifier, expires: now.Add(10 * time.Minute)}
	c.mu.Unlock()
	u := OAuthConfig(creds, c.origin+CallbackPath).AuthCodeURL(state, oauth2.AccessTypeOffline,
		oauth2.SetAuthURLParam("prompt", "consent"), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, u, http.StatusSeeOther)
}

// Callback exchanges the code and stores the refresh token.
func (c *Connect) Callback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	c.mu.Lock()
	p, ok := c.states[state]
	delete(c.states, state)
	c.mu.Unlock()
	if !ok || time.Now().After(p.expires) {
		http.Error(w, "This sign-in link expired or was already used. Start again from Sources.", http.StatusBadRequest)
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		c.back(w, r, "Google did not grant access ("+e+")", true)
		return
	}
	raw, err := c.st.Creds(r.Context(), p.account)
	if err != nil {
		c.back(w, r, "Account "+p.account+" is gone", true)
		return
	}
	creds, err := ParseCreds(raw)
	if err != nil {
		c.back(w, r, err.Error(), true)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	tok, err := OAuthConfig(creds, c.origin+CallbackPath).Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(p.verifier))
	if err != nil || tok.RefreshToken == "" {
		log.Printf("gcal connect %s: code exchange failed", p.account)
		c.back(w, r, "Google refused the code, or sent no refresh token. Check the client is a Web application in Production.", true)
		return
	}
	// Keep every other field as the owner wrote it; replace only the token.
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		c.back(w, r, "Stored credentials are not JSON", true)
		return
	}
	m["refresh_token"] = tok.RefreshToken
	b, _ := json.Marshal(m)
	if err := c.st.ReplaceCreds(r.Context(), p.account, raw, b); err != nil {
		c.back(w, r, "Could not save the token (the account changed meanwhile, or the save failed); connect again", true)
		return
	}
	log.Printf("gcal connect %s: refresh token stored", p.account)
	c.back(w, r, p.account+" connected. Enable it to start syncing.", false)
}

// Check validates the OAuth client and, once connected, reads one event.
// Without a refresh token it only checks the form: Connect comes next.
func Check(ctx context.Context, raw []byte) error {
	c, err := ParseCreds(raw)
	if err != nil {
		return err
	}
	if c.RefreshToken == "" {
		return nil
	}
	k0, err := Factory(time.UTC)(raw)
	if err != nil {
		return err
	}
	k := k0.(*Conn)
	octx := context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: 15 * time.Second})
	client := oauth2.NewClient(octx, k.oauth.TokenSource(octx, &oauth2.Token{RefreshToken: c.RefreshToken}))
	_, err = k.list(ctx, func(context.Context) error { return nil }, client, k.c.Calendars[0], url.Values{"maxResults": {"1"}})
	return err
}
