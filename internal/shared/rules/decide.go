package rules

import (
	"slices"
	"strings"
	"time"
)

// Decision states (DESIGN §7.3): a pending version waits for approval.
const (
	Allowed = "allowed"
	Pending = "pending"
	Denied  = "denied"
)

// How a match was satisfied without counting against the version.
const (
	SatisfiedApproved = "approved" // an approval of the version satisfies an approval rule
	SatisfiedWaived   = "waived"   // a waiver covers the rule for the version
)

// Match is one rule that matched a version, or failed to evaluate.
type Match struct {
	Rule     string   `json:"rule"`
	Mode     string   `json:"mode"`
	Effect   string   `json:"effect"`          // deny, or require for an approval rule
	Evidence []string `json:"evidence"`        // the advisories that made the rule match
	Error    string   `json:"error,omitempty"` // set if the rule failed to evaluate
	// Satisfied is set when the match does not count: SatisfiedApproved
	// or SatisfiedWaived.
	Satisfied string `json:"satisfied,omitempty"`
	// Rejected is set on an approval rule's match when an approver denied
	// the version: the rule then denies it.
	Rejected bool `json:"rejected,omitempty"`
}

// Outcome is what a set of rules says about one version.
type Outcome struct {
	State   string  // Allowed, Pending or Denied: what enforce rules say
	Shadow  string  // what the state would be if monitor rules were enforced too
	Matches []Match // in rule order
}

// Exemption is what an approver and waivers say about one version: it
// was approved, which satisfies approval rules, or denied, which makes
// them deny; and the rules waivers of it waive.
type Exemption struct {
	Approved bool
	Rejected bool
	Waived   []string // rule IDs
}

// Empty reports whether the exemption changes nothing.
func (e Exemption) Empty() bool { return !e.Approved && !e.Rejected && len(e.Waived) == 0 }

func (e Exemption) satisfies(r *Compiled) string {
	switch {
	case slices.Contains(e.Waived, r.ID):
		return SatisfiedWaived
	case e.Approved && r.Requires():
		return SatisfiedApproved
	}
	return ""
}

// Decide evaluates the deny and approval rules that apply at stage
// against facts, with nothing exempt.
func Decide(rules []*Compiled, stage string, f Facts) Outcome {
	return DecideWith(rules, stage, f, Exemption{})
}

// DecideWith evaluates the deny and approval rules that apply at stage
// against facts. Enforce rules give the state and every rule the shadow
// state, each as deny > pending > allowed; a match the exemption
// satisfies is kept but does not count. Age (require) rules are
// cooldown, which the engine applies, so they are left out. A rule that
// fails to evaluate counts as matched, so an enforce rule that cannot be
// evaluated refuses rather than admits (ARCH-FAIL-2); its error is in
// the match.
//
// A scan rule counts only when its scanner's latest verdict failed: it
// then denies, with the scanner as evidence ("scan:<name>").
func DecideWith(rules []*Compiled, stage string, f Facts, ex Exemption) Outcome {
	out := Outcome{State: Allowed, Shadow: Allowed}
	for _, r := range rules {
		m, ok := match(r, stage, f, ex)
		if !ok {
			continue
		}
		out.Matches = append(out.Matches, m)
		if m.Satisfied != "" {
			continue
		}
		state := Denied
		if r.Requires() && !m.Rejected {
			state = Pending
		}
		out.Shadow = worse(out.Shadow, state)
		if r.Mode == ModeEnforce {
			out.State = worse(out.State, state)
		}
	}
	return out
}

// ScanEvidence prefixes the scanner a scan rule's match names.
const ScanEvidence = "scan:"

// Rescan is a scan a version needs.
type Rescan struct {
	Scanner string
	Rule    string
}

// Rescans returns the scans a version needs at stage, one per scanner, by
// the scan rules that match it, and when a pass it has now next expires
// (zero if none will): a scanner with no verdict on it, an error, or a
// pass older than the rule's valid_for. A failing verdict needs none: it
// stands until a waiver lifts it. A rule that cannot be evaluated asks
// for its scan.
func Rescans(rules []*Compiled, stage string, f Facts) ([]Rescan, time.Time) {
	var out []Rescan
	var next time.Time
	for _, r := range rules {
		if !r.Scans() || !r.In(stage) || slices.ContainsFunc(out, func(x Rescan) bool { return x.Scanner == r.Scan.Scanner }) {
			continue
		}
		if ok, err := r.Match(f); err == nil && !ok {
			continue
		}
		v, seen := f.Scans[r.Scan.Scanner]
		expires := v.At.Add(time.Duration(r.Scan.ValidFor))
		switch {
		case !seen || v.Outcome == ScanError:
		case v.Outcome != ScanPass:
			continue
		case r.Scan.ValidFor <= 0:
			continue
		case expires.After(f.Now):
			if next.IsZero() || expires.Before(next) {
				next = expires
			}
			continue
		}
		out = append(out, Rescan{Scanner: r.Scan.Scanner, Rule: r.ID})
	}
	return out, next
}

// match is r's match of f at stage, if it matches, or ok false.
func match(r *Compiled, stage string, f Facts, ex Exemption) (Match, bool) {
	if (!r.Refuses() && !r.Requires() && !r.Scans()) || !r.In(stage) {
		return Match{}, false
	}
	if r.Scans() && f.Scans[r.Scan.Scanner].Outcome != ScanFail {
		return Match{}, false
	}
	ok, err := r.Match(f)
	if err == nil && !ok {
		return Match{}, false
	}
	m := Match{Rule: r.ID, Mode: r.Mode, Effect: EffectDeny, Satisfied: ex.satisfies(r)}
	switch {
	case r.Scans():
		m.Evidence = []string{ScanEvidence + r.Scan.Scanner}
	default:
		m.Evidence = evidence(r, f)
	}
	if r.Requires() {
		m.Effect = EffectRequire
		m.Rejected = ex.Rejected && m.Satisfied == ""
	}
	if err != nil {
		m.Error = err.Error()
	}
	return m, true
}

// worse returns the more restrictive of two states.
func worse(a, b string) string {
	rank := func(s string) int { return slices.Index([]string{Allowed, Pending, Denied}, s) }
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// evidence is the advisories that make r match on their own. If none
// does (the rule needs several, or tests something else), it is every
// advisory of the version.
func evidence(r *Compiled, f Facts) []string {
	var alone, all []string
	for _, a := range f.Advisories {
		all = append(all, a.ID)
		one := f
		one.Advisories = []Advisory{a}
		if ok, err := r.Match(one); err == nil && ok {
			alone = append(alone, a.ID)
		}
	}
	if len(alone) == 0 {
		alone = all
	}
	if alone == nil {
		alone = []string{}
	}
	slices.Sort(alone)
	return slices.Compact(alone)
}

// Reason is a one-line explanation of a refusal, for the package client
// (ARCH-API-9): the enforce rules that denied the version and their
// evidence or, for a pending version, the rules that want approval. The
// caller adds what to do next.
func (o Outcome) Reason() string {
	want := EffectDeny
	prefix := "denied by policy: "
	if o.State == Pending {
		want, prefix = EffectRequire, "pending approval: "
	}
	var parts []string
	for _, m := range o.Matches {
		if m.Mode != ModeEnforce || m.Satisfied != "" || (m.Effect != want && (!m.Rejected || want != EffectDeny)) {
			continue
		}
		s := "rule " + m.Rule
		switch {
		case m.Error != "":
			s += " (could not be evaluated)"
		case m.Rejected:
			s += " (approval denied)"
		case len(m.Evidence) > 0 && want == EffectDeny:
			s += " (" + strings.Join(m.Evidence, ", ") + ")"
		}
		parts = append(parts, s)
	}
	return prefix + strings.Join(parts, "; ")
}

// Explain is Reason with the next step, for the package client
// (ARCH-API-9); purl is the versioned package URL.
func (o Outcome) Explain(purl string) string { return o.Reason() + "; " + o.NextStep(purl) }

// NextStep is what to do about a refusal: how a pending version gets
// approved, or where the details of a denial are.
func (o Outcome) NextStep(purl string) string {
	if o.State == Pending {
		return "approval has been requested: an approver runs airlockctl approve " + purl + ", then try again"
	}
	return "details: airlockctl why " + purl
}
