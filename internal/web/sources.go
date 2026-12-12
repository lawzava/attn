package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/store"
)

// FieldKind says how a form field is shown and stored.
type FieldKind string

const (
	KindText   FieldKind = ""       // string
	KindSecret FieldKind = "secret" // string, never shown again; empty on edit keeps the stored value
	KindNumber FieldKind = "number" // whole number
	KindList   FieldKind = "list"   // one value per line or comma, stored as a JSON array
)

// Field is one credential or setting in a source's form; Key is its JSON key.
type Field struct {
	Key, Label, Help, Placeholder, Default string
	Kind                                   FieldKind
	Required                               bool
}

// Step is one instruction on where to get a credential.
type Step struct {
	Text, LinkText, Link string
}

// SourceType describes one kind of source for the guided forms.
type SourceType struct {
	ID            string // account id prefix, e.g. "imap"
	Name          string
	Summary       string
	LabelDefault  string
	LabelHelp     string
	StartDisabled bool // new reference-only accounts require an explicit opt-in
	Steps         []Step
	// Snippet is text to copy during setup, e.g. an app manifest or a redirect URI.
	SnippetLabel string
	Snippet      string
	Fields       []Field
	// Check tests credentials before they are saved; nil skips the test.
	Check func(ctx context.Context, creds []byte) error
	// ConnectURL, when set, is where a new account goes next (OAuth consent)
	// while its credentials lack a refresh_token.
	ConnectURL string
}

var labelPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func (s *Server) sourceType(id string) (SourceType, bool) {
	for _, t := range s.cfg.SourceTypes {
		if t.ID == id {
			return t, true
		}
	}
	return SourceType{}, false
}

// fieldView is a field as the form renders it.
type fieldView struct {
	Field
	Value string // never set for secrets
	Saved bool   // a secret is stored already
}

type sourceFormView struct {
	inboxView
	Type    SourceType
	Edit    bool
	Account string
	Label   string
	Fields  []fieldView
	Errors  []string
	Enable  bool
	Rev     string // edit: HMAC of the credentials the form was built from
}

func (s *Server) renderSourceForm(w http.ResponseWriter, v sourceFormView) {
	v.Title, v.View = v.Type.Name, "sources"
	s.render(w, "source_form.html", v)
}

// formFields prefills from stored creds (edit) or defaults (new); secrets stay empty.
func formFields(t SourceType, stored map[string]any, posted url.Values) []fieldView {
	out := make([]fieldView, 0, len(t.Fields))
	for _, f := range t.Fields {
		fv := fieldView{Field: f}
		v, has := stored[f.Key]
		switch {
		case f.Kind == KindSecret:
			fv.Saved = has && v != ""
		case posted != nil:
			fv.Value = posted.Get(f.Key)
		case has:
			switch x := v.(type) {
			case []any:
				parts := make([]string, 0, len(x))
				for _, p := range x {
					parts = append(parts, fmt.Sprint(p))
				}
				fv.Value = strings.Join(parts, "\n")
			case float64:
				fv.Value = strconv.FormatFloat(x, 'f', -1, 64)
			default:
				fv.Value = fmt.Sprint(x)
			}
		default:
			fv.Value = f.Default
		}
		out = append(out, fv)
	}
	return out
}

func (s *Server) sourceNewForm(w http.ResponseWriter, r *http.Request) {
	t, ok := s.sourceType(r.URL.Query().Get("type"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.renderSourceForm(w, sourceFormView{Type: t, Label: t.LabelDefault, Fields: formFields(t, nil, nil), Enable: !t.StartDisabled})
}

func (s *Server) sourceEditForm(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("account")
	t, stored, raw, err := s.loadSourceRaw(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	a, _ := s.st.Account(r.Context(), id)
	s.renderSourceForm(w, sourceFormView{Type: t, Edit: true, Account: id, Fields: formFields(t, stored, nil), Enable: a.Enabled, Rev: s.credsRev(raw)})
}

// loadSourceRaw returns the source type, the stored credentials as a map, and
// their bytes for the revision check and compare-and-swap.
func (s *Server) loadSourceRaw(ctx context.Context, id string) (SourceType, map[string]any, []byte, error) {
	src, _, err := store.SplitAccountID(id)
	if err != nil {
		return SourceType{}, nil, nil, err
	}
	t, ok := s.sourceType(src)
	if !ok {
		return t, nil, nil, errors.New("unknown source")
	}
	raw, err := s.st.Creds(ctx, id)
	if err != nil {
		return t, nil, nil, err
	}
	stored := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &stored); err != nil {
			return t, nil, nil, err
		}
	}
	return t, stored, raw, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// merge overlays the posted fields on stored creds, keeping keys the form does
// not show (e.g. a Google refresh token) and secrets left empty on edit.
func merge(t SourceType, stored map[string]any, form url.Values) (map[string]any, []string) {
	m := map[string]any{}
	for k, v := range stored {
		m[k] = v
	}
	var problems []string
	for _, f := range t.Fields {
		// Secrets are kept exactly as typed; other fields are trimmed.
		v := form.Get(f.Key)
		if f.Kind != KindSecret || strings.TrimSpace(v) == "" {
			v = strings.TrimSpace(v)
		}
		if _, had := stored[f.Key]; v == "" && !had && f.Default != "" {
			v = f.Default // a new account gets the default for an omitted field
		}
		if f.Kind == KindSecret && v == "" {
			if s, ok := m[f.Key].(string); ok && s != "" {
				continue
			}
		}
		if v == "" {
			if f.Required {
				problems = append(problems, f.Label+" is required")
			}
			delete(m, f.Key)
			continue
		}
		switch f.Kind {
		case KindNumber:
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				problems = append(problems, f.Label+" must be a whole number")
				continue
			}
			m[f.Key] = n
		case KindList:
			m[f.Key] = splitList(v)
		default:
			m[f.Key] = v
		}
	}
	return m, problems
}

// Check even when the optional connection test is skipped or JSON is pasted.
func checkDestination(id string, creds map[string]any) error {
	if strings.HasPrefix(id, "donetick:") {
		address, _ := creds["url"].(string)
		u, err := url.Parse(address)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("enter your Donetick server address, including https:// or http://")
		}
	}
	return nil
}

// sourceSave creates (POST /sources/new) or updates (POST /sources/edit) an account.
func (s *Server) sourceSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form too large", http.StatusRequestEntityTooLarge)
		return
	}
	ctx := r.Context()
	edit := r.URL.Path == "/sources/edit"
	var (
		t      SourceType
		stored = map[string]any{}
		orig   []byte // creds as loaded, for the compare-and-swap
		id     string
		label  string
	)
	if edit {
		id = r.PostForm.Get("account")
		var err error
		if t, stored, orig, err = s.loadSourceRaw(ctx, id); err != nil {
			http.NotFound(w, r)
			return
		}
	} else {
		var ok bool
		if t, ok = s.sourceType(r.PostForm.Get("type")); !ok {
			http.NotFound(w, r)
			return
		}
		label = strings.TrimSpace(r.PostForm.Get("label"))
		id = t.ID + ":" + label
	}
	v := sourceFormView{Type: t, Edit: edit, Account: id, Label: label, Enable: r.PostForm.Get("enable") != "", Rev: r.PostForm.Get("rev")}
	fail := func(problems ...string) {
		v.Errors = problems
		v.Fields = formFields(t, stored, r.PostForm)
		s.renderSourceForm(w, v)
	}
	// The form must have been built from the credentials stored now; the
	// compare-and-swap below then covers the rest of this request.
	if edit && !hmac.Equal([]byte(v.Rev), []byte(s.credsRev(orig))) {
		fail(conflictMsg(id))
		return
	}
	if !edit {
		if !labelPattern.MatchString(label) {
			fail("Name: use letters, digits, dot, dash or underscore, e.g. " + t.LabelDefault)
			return
		}
		if _, err := s.st.Account(ctx, id); err == nil {
			fail(id + " already exists; edit it from Sources instead")
			return
		}
	}
	m, problems := merge(t, stored, r.PostForm)
	if len(problems) > 0 {
		fail(problems...)
		return
	}
	if err := checkDestination(id, m); err != nil {
		fail(err.Error())
		return
	}
	raw, _ := json.Marshal(m)
	if t.Check != nil && r.PostForm.Get("skip_test") == "" {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := t.Check(cctx, raw)
		cancel()
		if err != nil {
			log.Printf("sources: test failed for %s", id)
			fail("Test failed: "+err.Error(), "Nothing was saved. Fix the values (secrets need typing again), or tick \"Save without testing\".")
			return
		}
	}
	save := func() error { return s.st.SetCreds(ctx, id, raw) }
	if edit {
		save = func() error { return s.st.ReplaceCreds(ctx, id, orig, raw) }
	}
	if err := save(); errors.Is(err, store.ErrConflict) {
		fail(conflictMsg(id))
		return
	} else if err != nil {
		fail("not saved: " + err.Error())
		return
	}
	if err := s.st.SetEnabled(ctx, id, v.Enable); err != nil {
		fail("saved, but not enabled: " + err.Error())
		return
	}
	log.Printf("sources: %s saved (enabled=%t)", id, v.Enable)
	if t.ConnectURL != "" {
		if rt, _ := m["refresh_token"].(string); rt == "" {
			http.Redirect(w, r, t.ConnectURL+"?account="+url.QueryEscape(id), http.StatusSeeOther)
			return
		}
	}
	msg := id + " saved"
	if v.Enable {
		msg += "; it starts syncing within a minute"
	}
	back(w, r, "/sources", msg, nil)
}

// sourcePurge removes an account and everything it brought in, after the
// owner typed its id.
func (s *Server) sourcePurge(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	_ = r.ParseForm()
	id := r.PostForm.Get("account")
	if id == "" || r.PostForm.Get("confirm") != id {
		back(w, r, "/sources", "", errors.New("type the account name exactly to remove it"))
		return
	}
	n, err := s.st.PurgeAccount(r.Context(), id, s.cfg.Now())
	if err != nil {
		back(w, r, "/sources", "", err)
		return
	}
	log.Printf("sources: %s purged", id)
	back(w, r, "/sources", fmt.Sprintf("Removed %s: %d items, %d observations, its credentials", id, n.Items, n.Observations), nil)
}

func conflictMsg(id string) string {
	return "The credentials for " + id + " changed while you were editing (another tab or Google Connect). Nothing was saved; open Edit again."
}

// credsRev identifies a version of stored credentials without revealing them:
// an HMAC under a random per-process key.
func (s *Server) credsRev(raw []byte) string {
	m := hmac.New(sha256.New, s.revKey)
	m.Write(raw)
	return hex.EncodeToString(m.Sum(nil))
}
