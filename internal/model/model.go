// Package model holds the types that flow through the pipeline:
// connectors → Observation → rules → correlation → Item → APIs.
package model

import (
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Severity orders how loudly an item asks for attention.
type Severity string

const (
	Urgent    Severity = "urgent"
	Attention Severity = "attention"
	FYI       Severity = "fyi"
)

func (s Severity) rank() int {
	switch s {
	case Urgent:
		return 3
	case Attention:
		return 2
	case FYI:
		return 1
	}
	return 0
}

// Valid reports whether s is one of the three severities.
func (s Severity) Valid() bool { return s.rank() > 0 }

// Max returns the louder of two severities.
func Max(a, b Severity) Severity {
	if b.rank() > a.rank() {
		return b
	}
	return a
}

// Clamp keeps s within [floor, ceiling]. Empty bounds are open.
func Clamp(s, floor, ceiling Severity) Severity {
	if floor != "" && s.rank() < floor.rank() {
		s = floor
	}
	if ceiling != "" && s.rank() > ceiling.rank() {
		s = ceiling
	}
	return s
}

// Kind says what sort of thing needs attention.
type Kind string

const (
	KindDM              Kind = "dm"
	KindMention         Kind = "mention"
	KindMail            Kind = "mail"
	KindInvite          Kind = "invite"
	KindEventSoon       Kind = "event_soon"
	KindEventChanged    Kind = "event_changed"
	KindTaskDue         Kind = "task_due"
	KindVPSAlert        Kind = "vps_alert"
	KindHeartbeatMissed Kind = "heartbeat_missed"
	KindCustom          Kind = "custom"
)

// Kinds lists every valid kind.
var Kinds = []Kind{KindDM, KindMention, KindMail, KindInvite, KindEventSoon,
	KindEventChanged, KindTaskDue, KindVPSAlert, KindHeartbeatMissed, KindCustom}

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool {
	return slices.Contains(Kinds, k)
}

// Source states a connector reports. Anything in Resolving closes the items
// the observation correlates with; acknowledging in attn never writes upstream.
const (
	StateNew      = "new"      // needs attention
	StateChanged  = "changed"  // an existing object changed
	StateSeen     = "seen"     // mail \Seen
	StateMoved    = "moved"    // mail left the folder
	StateDone     = "done"     // chore completed
	StateEnded    = "ended"    // meeting ended
	StateReplied  = "replied"  // the owner replied in the thread
	StateOK       = "ok"       // heartbeat or recovery
	StateIgnored  = "ignored"  // kept for dedup only, content dropped
	StateDeclined = "declined" // invite answered
)

var resolving = map[string]bool{StateSeen: true, StateMoved: true, StateDone: true,
	StateEnded: true, StateReplied: true, StateOK: true, StateDeclined: true}

// Resolving reports whether a source state closes correlated items.
func Resolving(state string) bool { return resolving[state] }

// MaxSummary bounds the stored summary, in runes.
const MaxSummary = 200

// Observation is one immutable fact from a source. Raw payloads, bodies and
// attachments never reach it: connectors build Summary from at most a subject
// or a first line.
type Observation struct {
	Source     string // slack, imap, gcal, donetick, vps, coolify, webhook, telegram, signal, attn
	AccountID  string // accounts.id, or a producer name for push sources
	DeliveryID string // unique per (source, account): the dedup key
	ObjectID   string // native object identity, e.g. folder/uidvalidity/uid
	Revision   string
	// OccurrenceKey collapses observations into one item within an account:
	// a Slack thread, an email References root, one calendar event.
	OccurrenceKey string
	OccurredAt    time.Time
	SourceState   string
	Actor         string // encrypted at rest
	Summary       string // encrypted at rest, ≤ MaxSummary runes
	Link          string // allowlisted scheme or empty
	// CorrelationKeys merge across sources on exact identity only:
	// "ical:<uid>/<recurrence-id>", "url:<canonical>", "coolify:<uuid>", "heartbeat:<name>".
	CorrelationKeys []string
	// Refs are validated and sealed by the store. Never log their locators.
	Refs []string
	// RefSnapshot limits attn:refs completion to the exact checked attachment
	// generations. It is internal checker metadata, never producer input.
	RefSnapshot map[int64]string `json:"-"`
	// MailMessageID adds a keyed correlation identity without enabling checks
	// until a producer explicitly attaches the corresponding mail reference.
	MailMessageID string

	// Proposal from the connector; rules may change or drop it.
	Kind      Kind
	Severity  Severity
	DueAt     time.Time
	ExpiresAt time.Time
}

// GroupKey is the item collapse key within one source account.
func (o Observation) GroupKey() string {
	k := o.OccurrenceKey
	if k == "" {
		k = o.ObjectID
	}
	return "grp:" + o.Source + "|" + o.AccountID + "|" + k
}

// Truncate cuts s to at most n runes on a rune boundary, adding an ellipsis.
func Truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// Item states.
const (
	ItemOpen     = "open"
	ItemAcked    = "acked"
	ItemSnoozed  = "snoozed"
	ItemResolved = "resolved"
)

// Visibility values. Household is opt-in per item and never set by a scorer.
const (
	Private   = "private"
	Household = "household"
)

// Item is one thing that needs the owner's attention, as the owner UI sees it.
type Item struct {
	ID            int64
	Kind          Kind
	Reason        string
	Severity      Severity
	Score         *float64
	ScoreReason   string
	State         string
	Count         int
	Source        string
	AccountID     string
	Actor         string
	Summary       string
	Link          string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	DueAt         time.Time
	ExpiresAt     time.Time
	SnoozedUntil  time.Time
	Visibility    string
	HouseholdText string
}

// HouseholdItem is the only item shape the household feed can carry. It has
// no field that could hold private text.
type HouseholdItem struct {
	ID       int64
	Kind     Kind
	Severity Severity
	Text     string
	Since    time.Time
}

// Action is what the rules decided to do with an observation.
type Action int

const (
	Ignore  Action = iota // keep only the dedup row
	Raise                 // create an item or add to the correlated one
	Resolve               // close correlated items
)

// Decision is the rules' verdict on one observation.
type Decision struct {
	Action    Action
	Kind      Kind
	Severity  Severity
	Reason    string // no content: built from kind and account label
	DueAt     time.Time
	ExpiresAt time.Time
}
