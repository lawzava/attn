// Package scorer defines the hook for a future LLM urgency scorer.
//
// No provider is wired in. The output type has no visibility field, so a
// scorer can never make an item household-visible, and the pipeline clamps
// any severity it suggests to the rules' floor and ceiling.
package scorer

import (
	"context"

	"github.com/lawzava/attn/internal/model"
)

// Mode says what the pipeline does with a score.
type Mode string

const (
	Off    Mode = "off"    // never called
	Shadow Mode = "shadow" // score recorded, severity untouched
	Apply  Mode = "apply"  // severity moved within the rules' bounds
)

// Input is what a scorer may read about an item.
type Input struct {
	Kind     model.Kind
	Severity model.Severity
	Reason   string
	Actor    string
	Summary  string
	Count    int
}

// Output is a scorer's opinion.
type Output struct {
	Score    float64 // 0..1
	Reason   string  // short, stored as score_reason
	Severity model.Severity
}

// Scorer rates an item. ok is false when it has no opinion.
type Scorer interface {
	Score(ctx context.Context, in Input) (out Output, ok bool, err error)
}

// Noop never has an opinion.
type Noop struct{}

// Score implements Scorer.
func (Noop) Score(context.Context, Input) (Output, bool, error) { return Output{}, false, nil }
