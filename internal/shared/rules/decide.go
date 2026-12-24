package rules

import (
	"slices"
	"strings"
)

// Decision states.
const (
	Allowed = "allowed"
	Denied  = "denied"
)

// Match is one rule that matched a version, or failed to evaluate.
type Match struct {
	Rule     string   `json:"rule"`
	Mode     string   `json:"mode"`
	Effect   string   `json:"effect"`
	Evidence []string `json:"evidence"`        // the version's advisory IDs
	Error    string   `json:"error,omitempty"` // set if the rule failed to evaluate
}

// Outcome is what a set of deny rules says about one version.
type Outcome struct {
	State   string  // Allowed or Denied: what enforce rules say
	Shadow  string  // what the state would be if monitor rules were enforced too
	Matches []Match // in rule order
}

// Decide evaluates the deny rules that apply at stage against facts. Age
// (require) rules are cooldown, which the engine applies, so they are
// left out. A rule that fails to evaluate counts as matched, so an
// enforce rule that cannot be evaluated refuses rather than admits
// (ARCH-FAIL-2); its error is in the match.
func Decide(rules []*Compiled, stage string, f Facts) Outcome {
	out := Outcome{State: Allowed, Shadow: Allowed}
	evidence := make([]string, 0, len(f.Advisories))
	for _, a := range f.Advisories {
		evidence = append(evidence, a.ID)
	}
	slices.Sort(evidence)
	for _, r := range rules {
		if r.Effect != EffectDeny || !r.In(stage) {
			continue
		}
		ok, err := r.Match(f)
		if err == nil && !ok {
			continue
		}
		m := Match{Rule: r.ID, Mode: r.Mode, Effect: r.Effect, Evidence: evidence}
		if err != nil {
			m.Error = err.Error()
		}
		out.Matches = append(out.Matches, m)
		out.Shadow = Denied
		if r.Mode == ModeEnforce {
			out.State = Denied
		}
	}
	return out
}

// Reason is a one-line explanation of a denial, for the package client
// (ARCH-API-9): the enforce rules that denied it and their evidence.
func (o Outcome) Reason() string {
	var parts []string
	for _, m := range o.Matches {
		if m.Mode != ModeEnforce {
			continue
		}
		s := "rule " + m.Rule
		switch {
		case m.Error != "":
			s += " (could not be evaluated)"
		case len(m.Evidence) > 0:
			s += " (" + strings.Join(m.Evidence, ", ") + ")"
		}
		parts = append(parts, s)
	}
	return "denied by policy: " + strings.Join(parts, "; ")
}
