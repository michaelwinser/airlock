package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/audit"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store/query"
)

// auditPolicy is what the audit log records of a policy revision.
type auditPolicy struct {
	Revision int64  `json:"revision"`
	Source   string `json:"source"`
}

// Apply implements policy.Service.
func (s *Store) Apply(ctx context.Context, actor string, doc policy.Document) (policy.Policy, bool, error) {
	rulesJSON, err := json.Marshal(doc.Rules)
	if err != nil {
		return policy.Policy{}, false, fmt.Errorf("apply policy %s: %w", doc.Name, err)
	}
	var (
		out     policy.Policy
		changed bool
	)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		latest, rev, err := lockPolicy(ctx, q, doc.Name)
		if err != nil {
			return err
		}
		if latest != nil && latest.Source.Valid && latest.Source.String == doc.Source {
			out, err = policyOut(*latest)
			return err
		}
		now := s.clk.Now().UTC()
		row := query.PolicyPolicy{
			Name: doc.Name, Revision: rev + 1, Source: pgtype.Text{String: doc.Source, Valid: true},
			FailMode: pgtype.Text{String: doc.FailMode, Valid: true}, Rules: rulesJSON,
			AppliedBy: actor, AppliedAt: pgtype.Timestamptz{Time: now, Valid: true},
		}
		if err := q.InsertPolicy(ctx, query.InsertPolicyParams(row)); err != nil {
			return fmt.Errorf("apply policy %s: %w", doc.Name, err)
		}
		if out, err = policyOut(row); err != nil {
			return err
		}
		changed = true
		if err := s.policyChanged(ctx, tx); err != nil {
			return err
		}
		var before any
		if latest != nil && latest.Source.Valid {
			before = auditPolicy{Revision: latest.Revision, Source: latest.Source.String}
		}
		return audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: now, Actor: actor, Action: "policy.apply", Target: "policy:" + doc.Name,
			Before: before, After: auditPolicy{Revision: row.Revision, Source: doc.Source},
		})
	})
	if err != nil {
		return policy.Policy{}, false, err //nolint:wrapcheck // Wrapped above.
	}
	return out, changed, nil
}

// Delete implements policy.Service.
func (s *Store) Delete(ctx context.Context, actor, name string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // Wrapped inside.
		q := query.New(tx)
		latest, rev, err := lockPolicy(ctx, q, name)
		if err != nil {
			return err
		}
		if latest == nil || !latest.Source.Valid {
			return fmt.Errorf("%w: no policy %s is in force", policy.ErrNotFound, name)
		}
		now := s.clk.Now().UTC()
		if err := q.InsertPolicy(ctx, query.InsertPolicyParams{
			Name: name, Revision: rev + 1, AppliedBy: actor, AppliedAt: pgtype.Timestamptz{Time: now, Valid: true},
		}); err != nil {
			return fmt.Errorf("delete policy %s: %w", name, err)
		}
		if err := s.policyChanged(ctx, tx); err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: now, Actor: actor, Action: "policy.delete", Target: "policy:" + name,
			Before: auditPolicy{Revision: latest.Revision, Source: latest.Source.String},
		})
	})
}

// lockPolicy locks a policy's revisions and returns its latest, if any,
// and its revision number (0 if none).
func lockPolicy(ctx context.Context, q *query.Queries, name string) (*query.PolicyPolicy, int64, error) {
	if err := q.LockPolicy(ctx, name); err != nil {
		return nil, 0, fmt.Errorf("lock policy %s: %w", name, err)
	}
	latest, err := q.LatestPolicy(ctx, name)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, 0, nil
	case err != nil:
		return nil, 0, fmt.Errorf("read policy %s: %w", name, err)
	}
	return &latest, latest.Revision, nil
}

// Policy implements policy.Service.
func (s *Store) Policy(ctx context.Context, name string) (policy.Policy, error) {
	row, err := query.New(s.pool).LatestPolicy(ctx, name)
	switch {
	case errors.Is(err, pgx.ErrNoRows) || (err == nil && !row.Source.Valid):
		return policy.Policy{}, fmt.Errorf("%w: no policy %s is in force", policy.ErrNotFound, name)
	case err != nil:
		return policy.Policy{}, fmt.Errorf("read policy %s: %w", name, err)
	}
	return policyOut(row)
}

// Policies implements policy.Service.
func (s *Store) Policies(ctx context.Context) ([]policy.Policy, error) {
	rows, err := query.New(s.pool).PoliciesInForce(ctx)
	if err != nil {
		return nil, fmt.Errorf("read policies: %w", err)
	}
	out := make([]policy.Policy, 0, len(rows))
	for _, r := range rows {
		p, err := policyOut(r)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func policyOut(r query.PolicyPolicy) (policy.Policy, error) {
	p := policy.Policy{
		Name: r.Name, Revision: r.Revision, Source: r.Source.String, FailMode: r.FailMode.String,
		AppliedBy: r.AppliedBy, AppliedAt: r.AppliedAt.Time.UTC(),
	}
	if err := json.Unmarshal(r.Rules, &p.Rules); err != nil {
		return policy.Policy{}, fmt.Errorf("read policy %s rules: %w", r.Name, err)
	}
	return p, nil
}
