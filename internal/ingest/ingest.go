// Package ingest serves the push endpoints under /in/:
//
//	POST /in/vps                HMAC (ATTN_VPS_SECRET): attn-send alerts, heartbeats, sessions
//	POST /in/webhook/{sender}   HMAC per sender, with a severity ceiling; always private
//	POST /in/app/{sender}       HMAC per app, scoped writes and status
//	POST /in/coolify/{token}    Coolify's webhook notification channel (secret in the path)
//	POST /in/donetick/{token}   Donetick's unsigned webhook: only triggers a refetch
//	POST /in/signal             HMAC (ATTN_SIGNAL_SECRET): the Signal sidecar contract
//
// Every endpoint caps the body at 64 KB and is rate limited. A request is
// answered 200 only after its observation is committed; a repeated
// idempotency key gets 409, which senders treat as delivered.
package ingest

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/clientip"
	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/pipeline"
	"github.com/lawzava/attn/internal/ratelimit"
	"github.com/lawzava/attn/internal/ref"
	"github.com/lawzava/attn/internal/sig"
	"github.com/lawzava/attn/internal/store"
)

// MaxBody caps every ingest request body.
const MaxBody = 64 << 10

// Sender is one custom webhook or app producer.
type Sender struct {
	Secret      []byte
	MaxSeverity model.Severity
}

// Ceilings returns the rules' per-account ceilings for the webhook senders.
func Ceilings(senders map[string]Sender) map[string]model.Severity {
	out := make(map[string]model.Severity, len(senders))
	for name, s := range senders {
		out["webhook:"+name] = s.MaxSeverity
	}
	return out
}

// Config configures the endpoints. An empty secret or token disables its endpoint.
type Config struct {
	VPSSecret      []byte
	VPSAccount     string
	Senders        map[string]Sender
	Apps           map[string]Sender
	CoolifyToken   string
	CoolifyAccount string
	DonetickToken  string
	OnDonetick     func()
	SignalSecret   []byte
	Now            func() time.Time
}

type handler struct {
	cfg   Config
	p     *pipeline.Pipeline
	limit *ratelimit.Limiter
	mux   *http.ServeMux
}

// New returns the /in/ handler.
func New(cfg Config, p *pipeline.Pipeline) http.Handler {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.VPSAccount == "" {
		cfg.VPSAccount = "vps:default"
	}
	if cfg.CoolifyAccount == "" {
		cfg.CoolifyAccount = "coolify:default"
	}
	h := &handler{cfg: cfg, p: p, limit: ratelimit.New(2, 60), mux: http.NewServeMux()}
	h.mux.HandleFunc("POST /in/vps", h.vps)
	h.mux.HandleFunc("POST /in/webhook/{sender}", h.webhook)
	if len(cfg.Apps) > 0 {
		h.mux.HandleFunc("POST /in/app/{sender}", h.app)
	}
	h.mux.HandleFunc("POST /in/coolify/{token}", h.coolify)
	h.mux.HandleFunc("POST /in/donetick/{token}", h.donetick)
	h.mux.HandleFunc("POST /in/signal", h.signal)
	return h
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.mux.ServeHTTP(w, r)
}

type httpError struct {
	code int
	msg  string
}

func (e httpError) Error() string { return e.msg }

func fail(code int, msg string) error { return httpError{code, msg} }

func reply(w http.ResponseWriter, code int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func (h *handler) authenticatedBody(w http.ResponseWriter, r *http.Request, name string, auth func([]byte) error) ([]byte, bool) {
	// Per producer and client address: a stranger hammering a public endpoint
	// must not use up the budget of the real sender.
	if !h.limit.Allow(name+"|"+clientip.Of(r), h.cfg.Now()) {
		log.Printf("ingest %s: rate limited", name)
		reply(w, http.StatusTooManyRequests, map[string]any{"error": "rate limited"})
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			reply(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "body over 64 KB"})
			return nil, false
		}
		reply(w, http.StatusBadRequest, map[string]any{"error": "unreadable body"})
		return nil, false
	}
	if err := auth(body); err != nil {
		log.Printf("ingest %s: rejected: %v", name, err)
		reply(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return nil, false
	}
	return body, true
}

// serve runs one request: rate limit, read, authenticate, then act.
func (h *handler) serve(w http.ResponseWriter, r *http.Request, name string, auth func(body []byte) error, act func(body []byte) (store.Result, error)) {
	body, ok := h.authenticatedBody(w, r, name, auth)
	if !ok {
		return
	}
	res, err := act(body)
	var he httpError
	switch {
	case errors.As(err, &he):
		reply(w, he.code, map[string]any{"error": he.msg})
	case err != nil:
		log.Printf("ingest %s: %v", name, err)
		reply(w, http.StatusInternalServerError, map[string]any{"error": "not stored"})
	case res.Duplicate:
		reply(w, http.StatusConflict, map[string]any{"status": "duplicate"})
	default:
		reply(w, http.StatusOK, map[string]any{"status": "ok", "item": res.ItemID})
	}
}

// signed is hmac bound to the request headers.
func (h *handler) signed(r *http.Request, secret []byte) func([]byte) error {
	return func(body []byte) error {
		if len(secret) == 0 {
			return errors.New("endpoint disabled")
		}
		return sig.Verify(r.Header, secret, body, h.cfg.Now())
	}
}

func tokenOK(got, want string) bool {
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func decodeStrict(body []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fail(http.StatusBadRequest, "malformed JSON: "+jsonProblem(err))
	}
	return nil
}

// jsonProblem names the problem without echoing input values.
func jsonProblem(err error) string {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("syntax error at byte %d", se.Offset)
	case errors.As(err, &te):
		return "wrong type for field " + te.Field
	case strings.HasPrefix(err.Error(), "json: unknown field"):
		return strings.TrimPrefix(err.Error(), "json: ")
	}
	return "invalid"
}

func checkID(id string) error {
	if id == "" || len(id) > 128 {
		return fail(http.StatusBadRequest, "id is required, at most 128 characters")
	}
	return nil
}

type vpsEvent struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"` // alert, resolve, heartbeat, session
	Name      string    `json:"name"`
	Severity  string    `json:"severity"`
	Summary   string    `json:"summary"`
	Link      string    `json:"link"`
	Refs      []string  `json:"refs"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (h *handler) vps(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, "vps", h.signed(r, h.cfg.VPSSecret), func(body []byte) (store.Result, error) {
		var e vpsEvent
		if err := decodeStrict(body, &e); err != nil {
			return store.Result{}, err
		}
		if err := checkID(e.ID); err != nil {
			return store.Result{}, err
		}
		if _, err := ref.Normalize(e.Refs); err != nil {
			return store.Result{}, fail(http.StatusBadRequest, err.Error())
		}
		if (e.Name == "" && !(e.Type == "resolve" && len(e.Refs) > 0)) || len(e.Name) > 128 {
			return store.Result{}, fail(http.StatusBadRequest, "name is required, at most 128 characters")
		}
		o := model.Observation{Source: "vps", AccountID: h.cfg.VPSAccount, DeliveryID: e.ID,
			Severity: model.Severity(e.Severity), Summary: e.Summary, Link: e.Link, OccurredAt: h.cfg.Now(), Refs: e.Refs, ExpiresAt: e.ExpiresAt}
		switch e.Type {
		case "alert", "resolve":
			o.ObjectID, o.OccurrenceKey, o.Kind = "alert/"+e.Name, "alert/"+e.Name, model.KindVPSAlert
			if o.Summary == "" {
				o.Summary = e.Name
			}
			if e.Type == "resolve" {
				o.SourceState = model.StateOK
			}
		case "session":
			o.ObjectID, o.OccurrenceKey, o.Kind = "session/"+e.Name, "session/"+e.Name, model.KindCustom
		case "heartbeat":
			if len(e.Refs) > 0 || !e.ExpiresAt.IsZero() {
				return store.Result{}, fail(http.StatusBadRequest, "heartbeat does not accept refs or expiry")
			}
			return h.p.Heartbeat(r.Context(), h.cfg.VPSAccount, e.Name, e.ID, h.cfg.Now())
		default:
			return store.Result{}, fail(http.StatusBadRequest, "type must be alert, resolve, heartbeat or session")
		}
		return h.p.Ingest(r.Context(), o)
	})
}

type webhookEvent struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Link      string    `json:"link"`
	Group     string    `json:"group"`
	State     string    `json:"state"` // open (default) or resolved
	Refs      []string  `json:"refs"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (h *handler) webhook(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("sender")
	s, ok := h.cfg.Senders[name]
	if !ok {
		s = Sender{} // empty secret: rejected below without revealing which senders exist
	}
	h.serve(w, r, "webhook:"+name, h.signed(r, s.Secret), func(body []byte) (store.Result, error) {
		var e webhookEvent
		if err := decodeStrict(body, &e); err != nil {
			return store.Result{}, err
		}
		if err := checkID(e.ID); err != nil {
			return store.Result{}, err
		}
		if _, err := ref.Normalize(e.Refs); err != nil {
			return store.Result{}, fail(http.StatusBadRequest, err.Error())
		}
		if e.Title == "" && e.State != "resolved" {
			return store.Result{}, fail(http.StatusBadRequest, "title is required")
		}
		group := e.Group
		if group == "" {
			group = e.ID
		}
		o := model.Observation{Source: "webhook", AccountID: "webhook:" + name, DeliveryID: e.ID,
			ObjectID: e.ID, OccurrenceKey: group, Kind: model.KindCustom, Severity: model.Severity(e.Severity),
			Summary: e.Title, Link: e.Link, Refs: e.Refs, ExpiresAt: e.ExpiresAt}
		switch e.State {
		case "", "open":
		case "resolved":
			o.SourceState = model.StateOK
		default:
			return store.Result{}, fail(http.StatusBadRequest, "state must be open or resolved")
		}
		return h.p.Ingest(r.Context(), o)
	})
}

type coolifyEvent struct {
	Success         bool   `json:"success"`
	Event           string `json:"event"`
	Message         string `json:"message"`
	ApplicationName string `json:"application_name"`
	ApplicationUUID string `json:"application_uuid"`
	DeploymentUUID  string `json:"deployment_uuid"`
	DatabaseName    string `json:"database_name"`
	DatabaseUUID    string `json:"database_uuid"`
	ServerName      string `json:"server_name"`
	ServerUUID      string `json:"server_uuid"`
	TaskName        string `json:"task_name"`
	TaskUUID        string `json:"task_uuid"`
	ServiceUUID     string `json:"service_uuid"`
	ContainerName   string `json:"container_name"`
	URL             string `json:"url"`
	DeploymentURL   string `json:"deployment_url"`
}

var coolifySeverity = map[string]model.Severity{
	"server_unreachable": model.Urgent, "backup_failed": model.Urgent, "restart_limit_reached": model.Urgent,
	"status_changed": model.Urgent, "container_stopped": model.Urgent,
	"deployment_failed": model.Attention, "task_failed": model.Attention, "docker_cleanup_failed": model.Attention,
	"high_disk_usage": model.Attention, "backup_success_with_s3_warning": model.Attention,
}

func (h *handler) coolify(w http.ResponseWriter, r *http.Request) {
	auth := func([]byte) error {
		if !tokenOK(r.PathValue("token"), h.cfg.CoolifyToken) {
			return errors.New("bad path token")
		}
		return nil
	}
	h.serve(w, r, "coolify", auth, func(body []byte) (store.Result, error) {
		var e coolifyEvent
		if err := json.Unmarshal(body, &e); err != nil || e.Event == "" {
			return store.Result{}, fail(http.StatusBadRequest, "not a Coolify notification")
		}
		// The resource the event is about; its uuid merges across Coolify events.
		uuid, name := firstOf(e.ApplicationUUID, e.DatabaseUUID, e.TaskUUID, e.ServiceUUID, e.ServerUUID, e.ContainerName),
			firstOf(e.ApplicationName, e.DatabaseName, e.TaskName, e.ServerName, e.ContainerName)
		// Coolify sends no delivery id. The body hash within one minute dedups
		// retries without merging a later, identical alert.
		sum := sha256.Sum256(body)
		delivery := hex.EncodeToString(sum[:12]) + "/" + h.cfg.Now().UTC().Format("200601021504")
		if e.DeploymentUUID != "" {
			delivery = e.Event + "/" + e.DeploymentUUID
		}
		o := model.Observation{Source: "coolify", AccountID: h.cfg.CoolifyAccount, DeliveryID: delivery,
			ObjectID: firstOf(uuid, e.Event), OccurrenceKey: firstOf(uuid, e.Event), Kind: model.KindVPSAlert,
			Summary: strings.TrimSpace(e.Message + " · " + name), Link: firstOf(e.DeploymentURL, e.URL)}
		if uuid != "" {
			o.CorrelationKeys = []string{"coolify:" + uuid}
		}
		switch {
		case e.Event == "test":
			o.Severity, o.Kind, o.OccurrenceKey = model.FYI, model.KindCustom, "test"
		case e.Success:
			o.SourceState = model.StateOK
		default:
			o.Severity = coolifySeverity[e.Event]
			if o.Severity == "" {
				o.Severity = model.FYI
			}
		}
		return h.p.Ingest(r.Context(), o)
	})
}

func firstOf(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func (h *handler) donetick(w http.ResponseWriter, r *http.Request) {
	if !h.limit.Allow("donetick|"+clientip.Of(r), h.cfg.Now()) {
		reply(w, http.StatusTooManyRequests, map[string]any{"error": "rate limited"})
		return
	}
	// The webhook is unsigned, so its content is never trusted: it only
	// triggers a refetch over the authenticated API.
	_, _ = io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, MaxBody))
	if !tokenOK(r.PathValue("token"), h.cfg.DonetickToken) || h.cfg.OnDonetick == nil {
		reply(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	h.cfg.OnDonetick()
	reply(w, http.StatusAccepted, map[string]any{"status": "refetching"})
}

// SignalMessage is the sidecar contract for Signal (see docs/signal.md).
type SignalMessage struct {
	ID     string `json:"id"`     // unique per message, e.g. "<sender>:<timestamp>"
	From   string `json:"from"`   // display name or number
	Group  string `json:"group"`  // group id, empty for a direct message
	Text   string `json:"text"`   // first line only; the sidecar truncates
	Thread string `json:"thread"` // conversation key: group id or sender id
}

func (h *handler) signal(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, "signal", h.signed(r, h.cfg.SignalSecret), func(body []byte) (store.Result, error) {
		var m SignalMessage
		if err := decodeStrict(body, &m); err != nil {
			return store.Result{}, err
		}
		if err := checkID(m.ID); err != nil {
			return store.Result{}, err
		}
		thread := firstOf(m.Thread, m.Group, m.From, m.ID)
		kind := model.KindDM
		if m.Group != "" {
			kind = model.KindMention
		}
		return h.p.Ingest(r.Context(), model.Observation{Source: "signal", AccountID: "signal:sidecar",
			DeliveryID: m.ID, ObjectID: m.ID, OccurrenceKey: thread, Kind: kind, Actor: m.From, Summary: m.Text})
	})
}
