package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/lawzava/attn/internal/clientip"
	"github.com/lawzava/attn/internal/store"
)

const (
	sessionCookie   = "__Host-attn"
	ceremonyCookie  = "__Host-attn-ceremony"
	sessionLifetime = 14 * 24 * time.Hour
	ceremonyTTL     = 5 * time.Minute
	maxAuthBody     = 64 << 10
)

// ownerID is the WebAuthn user handle of the single owner.
var ownerID = []byte("attn-owner")

type ownerUser struct{ creds []webauthn.Credential }

func (ownerUser) WebAuthnID() []byte                           { return ownerID }
func (ownerUser) WebAuthnName() string                         { return "owner" }
func (ownerUser) WebAuthnDisplayName() string                  { return "attn owner" }
func (u ownerUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (s *Server) owner(r *http.Request) (ownerUser, error) {
	raw, err := s.st.Passkeys(r.Context())
	if err != nil {
		return ownerUser{}, err
	}
	var u ownerUser
	for _, b := range raw {
		var c webauthn.Credential
		if err := json.Unmarshal(b, &c); err != nil {
			return u, err
		}
		u.creds = append(u.creds, c)
	}
	return u, nil
}

// ceremony is one begun WebAuthn exchange. It travels in the owner's own
// cookie, sealed with the master key, so no stranger can evict or read it.
// A finished challenge is remembered until it expires, so a captured cookie
// and response cannot be replayed.
type ceremony struct {
	Kind    string               `json:"k"`           // "login" or "enroll"
	Code    string               `json:"c,omitempty"` // enroll: the one-time code to consume on success
	Data    webauthn.SessionData `json:"d"`
	Expires time.Time            `json:"e"`
	// Instance ties the ceremony to this process: the spent set is in memory,
	// so a ceremony begun before a restart is refused rather than replayable.
	Instance string `json:"i"`
}

const ceremonyField = "web.ceremony"

func (s *Server) putCeremony(w http.ResponseWriter, c ceremony) bool {
	c.Expires = s.cfg.Now().Add(ceremonyTTL)
	c.Instance = s.instance
	b, err := json.Marshal(c)
	if err != nil {
		return false
	}
	ct, err := s.cfg.Sealer.Seal(ceremonyField, b)
	if err != nil {
		return false
	}
	http.SetCookie(w, &http.Cookie{Name: ceremonyCookie, Value: base64.RawURLEncoding.EncodeToString(ct), Path: "/",
		MaxAge: int(ceremonyTTL.Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	return true
}

// takeCeremony opens the request's ceremony of the given kind and clears the cookie.
func (s *Server) takeCeremony(w http.ResponseWriter, r *http.Request, kind string) (ceremony, error) {
	http.SetCookie(w, &http.Cookie{Name: ceremonyCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	ck, err := r.Cookie(ceremonyCookie)
	if err != nil {
		return ceremony{}, errNoCeremony
	}
	ct, err := base64.RawURLEncoding.DecodeString(ck.Value)
	if err != nil {
		return ceremony{}, errNoCeremony
	}
	pt, err := s.cfg.Sealer.Open(ceremonyField, ct)
	if err != nil {
		return ceremony{}, errNoCeremony
	}
	var c ceremony
	if err := json.Unmarshal(pt, &c); err != nil || c.Kind != kind || c.Instance != s.instance || !s.cfg.Now().Before(c.Expires) {
		return ceremony{}, errNoCeremony
	}
	return c, nil
}

// spend records a verified ceremony's challenge. It reports false if the
// challenge was already used. Only verified finishes reach it, so strangers
// cannot grow the set.
func (s *Server) spend(c ceremony) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now() // read under the lock, with the prune below
	// Checked under the lock: a finish that verified just before expiry must
	// not outlive the marker a concurrent finish left.
	if !now.Before(c.Expires) {
		return false
	}
	for ch, exp := range s.spent {
		if now.After(exp) {
			delete(s.spent, ch)
		}
	}
	if _, used := s.spent[c.Data.Challenge]; used {
		return false
	}
	s.spent[c.Data.Challenge] = c.Expires
	return true
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request) {
	tok, err := s.st.CreateToken(r.Context(), "owner", store.ScopeSession, sessionLifetime, s.cfg.Now())
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "session not created")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", MaxAge: int(sessionLifetime.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, "login.html", map[string]any{"Title": "Sign in"})
}

func (s *Server) enrollPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, "enroll.html", map[string]any{"Title": "Add a passkey"})
}

func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.ceremonyLimit.Allow("begin:"+clientip.Of(r), s.cfg.Now()) {
		jsonError(w, http.StatusTooManyRequests, "too many sign-in attempts; wait a minute")
		return
	}
	opts, data, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		log.Printf("login begin: %v", err)
		jsonError(w, http.StatusInternalServerError, "login unavailable")
		return
	}
	if !s.putCeremony(w, ceremony{Kind: "login", Data: *data}) {
		jsonError(w, http.StatusTooManyRequests, "too many sign-ins in progress")
		return
	}
	writeJSON(w, opts)
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
	c, err := s.takeCeremony(w, r, "login")
	if err != nil {
		jsonError(w, http.StatusUnauthorized, "start the sign-in again")
		return
	}
	u, err := s.owner(r)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "passkeys unreadable")
		return
	}
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		if !bytes.Equal(userHandle, ownerID) {
			return nil, errNoCeremony
		}
		return u, nil
	}
	_, cred, err := s.wa.FinishPasskeyLogin(handler, c.Data, r)
	if err != nil {
		log.Printf("login finish: refused")
		jsonError(w, http.StatusUnauthorized, "passkey not accepted")
		return
	}
	if cred.Authenticator.CloneWarning {
		log.Printf("login finish: sign counter went backwards; refusing a possibly cloned passkey")
		jsonError(w, http.StatusUnauthorized, "passkey not accepted")
		return
	}
	if !s.spend(c) {
		log.Printf("login finish: replayed ceremony refused")
		jsonError(w, http.StatusUnauthorized, "start the sign-in again")
		return
	}
	if b, err := json.Marshal(cred); err == nil {
		_ = s.st.SavePasskey(r.Context(), cred.ID, b, s.cfg.Now())
	}
	s.startSession(w, r)
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *Server) enrollBegin(w http.ResponseWriter, r *http.Request) {
	if !s.ceremonyLimit.Allow("begin:"+clientip.Of(r), s.cfg.Now()) {
		jsonError(w, http.StatusTooManyRequests, "too many attempts; wait a minute")
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		jsonError(w, http.StatusBadRequest, "send the enrollment code")
		return
	}
	tok, err := s.st.LookupToken(r.Context(), in.Code, s.cfg.Now())
	if err != nil || tok.Scope != store.ScopeEnroll {
		log.Printf("enroll begin: bad code")
		jsonError(w, http.StatusUnauthorized, "code not valid")
		return
	}
	u, err := s.owner(r)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "passkeys unreadable")
		return
	}
	var exclude []protocol.CredentialDescriptor
	for _, c := range u.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, data, err := s.wa.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(exclude),
	)
	if err != nil {
		log.Printf("enroll begin: %v", err)
		jsonError(w, http.StatusInternalServerError, "enrollment unavailable")
		return
	}
	if !s.putCeremony(w, ceremony{Kind: "enroll", Code: in.Code, Data: *data}) {
		jsonError(w, http.StatusTooManyRequests, "too many enrollments in progress")
		return
	}
	writeJSON(w, opts)
}

func (s *Server) enrollFinish(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
	c, err := s.takeCeremony(w, r, "enroll")
	if err != nil {
		jsonError(w, http.StatusUnauthorized, "start the enrollment again")
		return
	}
	u, err := s.owner(r)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "passkeys unreadable")
		return
	}
	cred, err := s.wa.FinishRegistration(u, c.Data, r)
	if err != nil {
		log.Printf("enroll finish: refused")
		jsonError(w, http.StatusUnauthorized, "passkey not accepted")
		return
	}
	if !s.spend(c) {
		jsonError(w, http.StatusUnauthorized, "start the enrollment again")
		return
	}
	// Spend the code only once the passkey checks out, and only once.
	if _, err := s.st.ConsumeToken(r.Context(), c.Code, store.ScopeEnroll, s.cfg.Now()); err != nil {
		jsonError(w, http.StatusUnauthorized, "code not valid")
		return
	}
	b, err := json.Marshal(cred)
	if err == nil {
		err = s.st.SavePasskey(r.Context(), cred.ID, b, s.cfg.Now())
	}
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "passkey not saved")
		return
	}
	log.Printf("enroll: passkey added")
	s.startSession(w, r)
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if tok, err := s.st.LookupToken(r.Context(), c.Value, s.cfg.Now()); err == nil && tok.Scope == store.ScopeSession {
			_ = s.st.RevokeToken(r.Context(), tok.ID)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	if r.Header.Get("Content-Type") == "application/json" {
		writeJSON(w, map[string]string{"status": "ok"})
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
