// Package ref validates content-free source identities. Locators must not be logged.
package ref

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxRefs = 8
const MaxBytes = 256

type Outcome string

const (
	Unknown Outcome = "unknown"
	Open    Outcome = "open"
	Done    Outcome = "done"
)

// Result separates positive completion from definitive absence. Absence remains
// unknown until the caller verifies prior Open evidence for each attachment.
type Result struct {
	Outcome Outcome
	Absent  bool
}

// Before throttles each upstream request, including multi-request checks.
type Before func(context.Context) error

func Wait(ctx context.Context, before Before) bool {
	if ctx.Err() != nil {
		return false
	}
	return before == nil || before(ctx) == nil
}

type Ref struct{ Scheme, Locator string }

func (r Ref) String() string { return r.Scheme + ":" + r.Locator }

var component = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*$`)

// Parse accepts mail:Message-ID, donetick:chore-id and github:owner/repo/number.
// GitHub's owner/repo#number spelling is accepted too.
func Parse(s string) (Ref, error) {
	bad := errors.New("invalid source reference")
	if len(s) > MaxBytes || !utf8.ValidString(s) {
		return Ref{}, bad
	}
	for _, c := range s {
		if !unicode.IsPrint(c) || unicode.IsSpace(c) {
			return Ref{}, bad
		}
	}
	scheme, loc, ok := strings.Cut(s, ":")
	if !ok || loc == "" {
		return Ref{}, bad
	}
	r := Ref{Scheme: strings.ToLower(scheme), Locator: loc}
	switch r.Scheme {
	case "mail":
		if strings.HasPrefix(loc, "<") && strings.HasSuffix(loc, ">") {
			loc = loc[1 : len(loc)-1]
		}
		local, domain, ok := strings.Cut(loc, "@")
		if !ok || local == "" || domain == "" || strings.ContainsAny(loc, "<>\"\\") || strings.Contains(domain, "@") {
			return Ref{}, bad
		}
		r.Locator = local + "@" + strings.ToLower(domain)
	case "github":
		if strings.Contains(loc, "#") {
			path, number, _ := strings.Cut(loc, "#")
			if strings.Count(path, "/") != 1 || strings.ContainsAny(number, "/#") {
				return Ref{}, bad
			}
			loc = path + "/" + number
		}
		parts := strings.Split(loc, "/")
		if len(parts) != 3 || !component.MatchString(parts[0]) || !component.MatchString(parts[1]) {
			return Ref{}, bad
		}
		n, err := strconv.ParseUint(parts[2], 10, 64)
		if err != nil || n == 0 {
			return Ref{}, bad
		}
		r.Locator = strings.ToLower(parts[0]+"/"+parts[1]) + "/" + strconv.FormatUint(n, 10)
	case "donetick":
		n, err := strconv.ParseUint(loc, 10, 64)
		if err != nil || n == 0 {
			return Ref{}, bad
		}
		r.Locator = strconv.FormatUint(n, 10)
	default:
		return Ref{}, bad
	}
	return r, nil
}

// Normalize validates the count before deduplicating normalized identities.
func Normalize(in []string) ([]Ref, error) {
	if len(in) > MaxRefs {
		return nil, errors.New("at most 8 source references")
	}
	var out []Ref
	seen := map[string]bool{}
	for _, s := range in {
		r, err := Parse(s)
		if err != nil {
			return nil, err
		}
		if !seen[r.String()] {
			out = append(out, r)
			seen[r.String()] = true
		}
	}
	return out, nil
}
