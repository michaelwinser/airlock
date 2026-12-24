package policy

import (
	"fmt"
	"slices"

	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// Compiled is what the policies in force put in a snapshot: their rules,
// fail mode and cooldown. It is nil when no policy is in force.
func Compiled(ps []Policy) (*snapshot.Policy, *snapshot.Cooldown, error) {
	if len(ps) == 0 {
		return nil, nil, nil
	}
	pol := &snapshot.Policy{FailMode: FailOpen, Rules: []rules.Rule{}}
	cool := &snapshot.Cooldown{Ecosystems: map[string]rules.Duration{}}
	for _, p := range ps {
		if p.FailMode != FailOpen {
			pol.FailMode = FailClosed
		}
		for _, r := range p.Rules {
			pol.Rules = append(pol.Rules, r)
			if r.Effect != rules.EffectRequire || r.Mode != rules.ModeEnforce || r.Age <= 0 {
				continue
			}
			if err := cooldown(cool, r); err != nil {
				return nil, nil, fmt.Errorf("policy %s revision %d: %w", p.Name, p.Revision, err)
			}
		}
	}
	return pol, cool, nil
}

// cooldown adds an enforce age rule to the cooldown of each ecosystem it
// applies to; several rules for one ecosystem take the longest age.
func cooldown(cool *snapshot.Cooldown, r rules.Rule) error {
	c, err := rules.Compile(r)
	if err != nil {
		return err //nolint:wrapcheck // Names the rule.
	}
	for _, eco := range Ecosystems {
		ok, err := c.ForEcosystem(eco)
		if err != nil {
			return err //nolint:wrapcheck // Names the rule.
		}
		if ok && r.Age > cool.Ecosystems[eco] {
			cool.Ecosystems[eco] = r.Age
		}
	}
	return nil
}

// DenialReason is the one line a package client sees when a version is
// refused (ARCH-API-9): which rules denied it and on what evidence, the
// decision ID, and where to find out more. The engine prefixes it with
// the version.
func DenialReason(d Decision) string {
	return rules.Outcome{Matches: d.Matches}.Reason() + "; decision " + d.ID + "; details: airlockctl why " + d.PURL
}

// SortDenied sorts denials as snapshots carry them.
func SortDenied(ds []snapshot.Denied) {
	slices.SortFunc(ds, func(a, b snapshot.Denied) int {
		switch {
		case a.PURL < b.PURL:
			return -1
		case a.PURL > b.PURL:
			return 1
		}
		return 0
	})
}
