package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/safelink"
	"github.com/lawzava/attn/internal/store"
)

var appKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Decode tokens rather than a struct: reject duplicate, case-folded and
// null fields, including fields that do not belong to this operation.
func appFields(body []byte) (map[string]string, bool) {
	d := json.NewDecoder(bytes.NewReader(body))
	if t, err := d.Token(); err != nil || t != json.Delim('{') || !utf8.Valid(body) {
		return nil, false
	}
	fields := make(map[string]string)
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, false
		}
		key, ok := k.(string)
		if _, exists := fields[key]; !ok || exists {
			return nil, false
		}
		v, err := d.Token()
		value, ok := v.(string)
		if err != nil || !ok || value == "" {
			return nil, false
		}
		fields[key] = value
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	_, err := d.Token()
	return fields, err == io.EOF
}

func appObservation(name string, f map[string]string) (model.Observation, bool) {
	o := model.Observation{Source: "app", AccountID: "app:" + name, Kind: model.KindCustom,
		OccurrenceKey: f["group"], DeliveryID: f["id"], Summary: f["title"],
		Severity: model.Severity(f["severity"]), Link: f["link"]}
	if !appKey.MatchString(o.OccurrenceKey) {
		return o, false
	}
	if f["op"] == "status" {
		return o, len(f) == 2
	}
	if !appKey.MatchString(o.DeliveryID) {
		return o, false
	}
	if f["op"] == "resolve" {
		o.SourceState = model.StateOK
		return o, len(f) == 3
	}
	if f["op"] != "open" || strings.TrimSpace(o.Summary) == "" || utf8.RuneCountInString(o.Summary) > model.MaxSummary {
		return o, false
	}
	for k := range f {
		switch k {
		case "op", "group", "id", "title":
		case "severity":
			if !o.Severity.Valid() {
				return o, false
			}
		case "link":
			if safelink.Clean(o.Link) == "" {
				return o, false
			}
		case "expires_at":
			t, err := time.Parse(time.RFC3339, f[k])
			if err != nil || t.IsZero() {
				return o, false
			}
			o.ExpiresAt = t
		default:
			return o, false
		}
	}
	return o, true
}

func (h *handler) app(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("sender")
	s, known := h.cfg.Apps[name]
	bucket := "app:unconfigured:"
	if known {
		bucket = "app:" + name
	}
	body, ok := h.authenticatedBody(w, r, bucket, h.signed(r, s.Secret))
	if !ok {
		return
	}
	fields, parsed := appFields(body)
	o, valid := appObservation(name, fields)
	if !parsed || !valid {
		reply(w, 400, map[string]any{"error": "invalid app request"})
		return
	}
	if fields["op"] == "status" {
		state, err := h.p.Store.AppState(r.Context(), name, o.OccurrenceKey)
		switch {
		case errors.Is(err, store.ErrNotFound):
			reply(w, 404, map[string]any{"error": "not found"})
		case err != nil:
			reply(w, 500, map[string]any{"error": "storage failed"})
		default:
			reply(w, 200, map[string]any{"state": state})
		}
		return
	}
	res, err := h.p.Ingest(r.Context(), o)
	switch {
	case err != nil:
		reply(w, 500, map[string]any{"error": "storage failed"})
	case res.Duplicate:
		reply(w, 409, map[string]any{"status": "duplicate"})
	default:
		reply(w, 200, map[string]any{"status": "ok"})
	}
}
