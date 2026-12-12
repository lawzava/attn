package rules

import (
	"testing"
	"time"

	"github.com/lawzava/attn/internal/model"
)

func obs(kind model.Kind, sev model.Severity, state string) model.Observation {
	return model.Observation{Source: "webhook", AccountID: "webhook:ci", Kind: kind, Severity: sev, SourceState: state}
}

func TestDecide(t *testing.T) {
	p := Policy{Ceilings: map[string]model.Severity{"webhook:ci": model.Attention}}
	due := time.Unix(1_800_000_000, 0)
	cases := []struct {
		name string
		o    model.Observation
		want model.Decision
	}{
		{"resolving state resolves", obs(model.KindDM, "", model.StateSeen), model.Decision{Action: model.Resolve}},
		{"ignored state ignores", obs(model.KindMail, "", model.StateIgnored), model.Decision{Action: model.Ignore}},
		{"default severity per kind", model.Observation{Source: "slack", AccountID: "slack:acme", Kind: model.KindDM, SourceState: model.StateNew},
			model.Decision{Action: model.Raise, Kind: model.KindDM, Severity: model.Attention, Reason: "Slack DM · acme"}},
		{"mail is never urgent", model.Observation{Source: "imap", AccountID: "imap:mbox", Kind: model.KindMail, Severity: model.Urgent, SourceState: model.StateNew},
			model.Decision{Action: model.Raise, Kind: model.KindMail, Severity: model.Attention, Reason: "Mail · mbox"}},
		{"missed heartbeat has an attention floor", model.Observation{Source: "attn", AccountID: "attn:heartbeat", Kind: model.KindHeartbeatMissed, Severity: model.FYI, SourceState: model.StateNew},
			model.Decision{Action: model.Raise, Kind: model.KindHeartbeatMissed, Severity: model.Attention, Reason: "Heartbeat missed · heartbeat"}},
		{"sender ceiling caps severity", obs(model.KindCustom, model.Urgent, model.StateNew),
			model.Decision{Action: model.Raise, Kind: model.KindCustom, Severity: model.Attention, Reason: "Webhook · ci"}},
		{"unknown kind becomes custom", obs("weird", model.FYI, model.StateNew),
			model.Decision{Action: model.Raise, Kind: model.KindCustom, Severity: model.FYI, Reason: "Webhook · ci"}},
		{"due date carries over", model.Observation{Source: "donetick", AccountID: "donetick:home", Kind: model.KindTaskDue, SourceState: model.StateNew, DueAt: due},
			model.Decision{Action: model.Raise, Kind: model.KindTaskDue, Severity: model.Attention, Reason: "Chore due · home", DueAt: due}},
	}
	for _, c := range cases {
		if got := p.Decide(c.o); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestBoundsCoverEveryKind(t *testing.T) {
	for _, k := range model.Kinds {
		f, c := Bounds(k)
		if !f.Valid() || !c.Valid() || model.Clamp(c, f, "") != c {
			t.Errorf("%s: floor %q ceiling %q", k, f, c)
		}
	}
}
