// Package rules turns an observation into a decision: raise an item, resolve
// correlated items, or keep only the dedup row. Rules are pure functions, and
// their severity floors and ceilings also bound any scorer.
package rules

import (
	"strings"

	"github.com/lawzava/attn/internal/model"
)

type kindRule struct {
	label               string
	def, floor, ceiling model.Severity
}

var kinds = map[model.Kind]kindRule{
	model.KindDM:              {"DM", model.Attention, model.FYI, model.Urgent},
	model.KindMention:         {"Mention", model.Attention, model.FYI, model.Urgent},
	model.KindMail:            {"Mail", model.FYI, model.FYI, model.Attention},
	model.KindInvite:          {"Invite", model.Attention, model.FYI, model.Attention},
	model.KindEventSoon:       {"Starts soon", model.Urgent, model.Attention, model.Urgent},
	model.KindEventChanged:    {"Event changed", model.Attention, model.FYI, model.Urgent},
	model.KindTaskDue:         {"Chore due", model.Attention, model.FYI, model.Attention},
	model.KindVPSAlert:        {"VPS alert", model.Attention, model.FYI, model.Urgent},
	model.KindHeartbeatMissed: {"Heartbeat missed", model.Attention, model.Attention, model.Urgent},
	model.KindCustom:          {"", model.FYI, model.FYI, model.Urgent},
}

var sourceLabels = map[string]string{
	"app":   "App",
	"slack": "Slack", "imap": "Mail", "gcal": "Calendar", "donetick": "Donetick", "vps": "VPS",
	"coolify": "Coolify", "webhook": "Webhook", "telegram": "Telegram", "signal": "Signal", "attn": "attn",
}

// Bounds returns the severity floor and ceiling for a kind.
func Bounds(k model.Kind) (floor, ceiling model.Severity) {
	r, ok := kinds[k]
	if !ok {
		r = kinds[model.KindCustom]
	}
	return r.floor, r.ceiling
}

// Policy holds the configuration rules need.
type Policy struct {
	// Ceilings caps severity per account, e.g. per webhook sender.
	Ceilings map[string]model.Severity
}

// Decide returns what to do with o.
func (p Policy) Decide(o model.Observation) model.Decision {
	switch {
	case o.SourceState == model.StateIgnored:
		return model.Decision{Action: model.Ignore}
	case model.Resolving(o.SourceState):
		return model.Decision{Action: model.Resolve}
	}
	kind := o.Kind
	r, ok := kinds[kind]
	if !ok {
		kind, r = model.KindCustom, kinds[model.KindCustom]
	}
	sev := o.Severity
	if !sev.Valid() {
		sev = r.def
	}
	sev = model.Clamp(sev, r.floor, r.ceiling)
	if c, ok := p.Ceilings[o.AccountID]; ok {
		sev = model.Clamp(sev, "", c)
	}
	return model.Decision{
		Action:    model.Raise,
		Kind:      kind,
		Severity:  sev,
		Reason:    reason(o, kind, r),
		DueAt:     o.DueAt,
		ExpiresAt: o.ExpiresAt,
	}
}

// reason names the kind and the account label, never content.
func reason(o model.Observation, kind model.Kind, r kindRule) string {
	label := o.AccountID
	if i := strings.IndexByte(label, ':'); i >= 0 {
		label = label[i+1:]
	}
	what := r.label
	src := sourceLabels[o.Source]
	switch {
	case kind == model.KindCustom || kind == model.KindMail:
		if src != "" {
			what = src
		}
	case kind == model.KindDM || kind == model.KindMention:
		if src != "" {
			what = src + " " + r.label
		}
	}
	return what + " · " + label
}
