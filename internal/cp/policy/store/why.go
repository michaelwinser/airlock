package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store/query"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// Why implements policy.Service.
func (s *Store) Why(ctx context.Context, purl string) (policy.Why, error) {
	w := policy.Why{PURL: purl}
	d, events, err := s.DecisionFor(ctx, purl)
	switch {
	case errors.Is(err, policy.ErrNotFound):
	case err != nil:
		return policy.Why{}, err
	default:
		w.Decision, w.History = &d, events
		if len(events) > 0 {
			row, err := query.New(s.pool).FirstSnapshotWith(ctx, events[len(events)-1].Seq)
			switch {
			case errors.Is(err, pgx.ErrNoRows): // Not in a snapshot yet.
			case err != nil:
				return policy.Why{}, fmt.Errorf("read snapshot revisions: %w", err)
			default:
				w.Revision, w.RevisionAt = row.Revision, row.IssuedAt.Time.UTC()
			}
		}
	}
	if w.Cooldown, err = s.ageRules(ctx, purl); err != nil {
		return policy.Why{}, err
	}
	var id int64 // No decision: no approval, but waivers may cover it.
	if w.Decision != nil {
		id = w.Decision.VersionID
	}
	ex, err := s.Exemptions(ctx, map[int64]string{id: purl})
	if err != nil {
		return policy.Why{}, err
	}
	w.Exempt = ex[id]
	if w.Scans, err = s.ScanVerdicts(ctx, purl); err != nil {
		return policy.Why{}, err
	}
	if w.Rescans, err = rescansOf(ctx, query.New(s.pool), purl); err != nil {
		return policy.Why{}, err
	}
	return w, nil
}

// ageRules are the age rules in force for purl's ecosystem.
func (s *Store) ageRules(ctx context.Context, purl string) ([]policy.AgeRule, error) {
	eco, _, _ := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
	ps, err := s.Policies(ctx)
	if err != nil {
		return nil, err
	}
	var out []policy.AgeRule
	for _, p := range ps {
		for _, r := range p.Rules {
			if r.Effect != rules.EffectRequire || r.Age <= 0 {
				continue
			}
			c, err := rules.Compile(r)
			if err != nil {
				return nil, fmt.Errorf("compile %s: %w", r.ID, err)
			}
			if ok, err := c.ForEcosystem(eco); err == nil && ok {
				out = append(out, policy.AgeRule{Rule: r.ID, Mode: r.Mode, Age: time.Duration(r.Age)})
			}
		}
	}
	return out, nil
}
