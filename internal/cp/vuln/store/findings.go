package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/store/query"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

// Matching is one matching transaction, holding the locks of the packages
// it was opened for.
type Matching struct {
	tx  pgx.Tx
	q   *query.Queries
	s   *Store
	ids id.Generator
}

// Tx is the transaction, for work that must commit with the findings,
// such as enqueueing their notifications.
func (m *Matching) Tx() pgx.Tx { return m.tx }

// Match runs fn in one transaction holding the matching locks of pkgs
// (versionless package URLs). fn reads advisories and reconciles findings
// through m; whatever fn reads from the catalog it should read after Match
// has the locks, so it sees what other matching transactions committed.
func (s *Store) Match(ctx context.Context, ids id.Generator, pkgs []string, fn func(ctx context.Context, m *Matching) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // Wrapped inside.
		q := query.New(tx)
		if err := q.LockPackages(ctx, pkgs); err != nil {
			return fmt.Errorf("lock packages: %w", err)
		}
		return fn(ctx, &Matching{tx: tx, q: q, s: s, ids: ids})
	})
}

// Advisories returns every stored advisory naming any of pkgs, withdrawn
// ones included.
func (m *Matching) Advisories(ctx context.Context, pkgs []string) ([]vuln.Advisory, error) {
	rows, err := m.q.AdvisoriesForPackages(ctx, pkgs)
	if err != nil {
		return nil, fmt.Errorf("read advisories: %w", err)
	}
	out := make([]vuln.Advisory, 0, len(rows))
	for _, r := range rows {
		a, err := vuln.ParseOSV(r.Doc)
		if err != nil {
			return nil, fmt.Errorf("stored advisory %s: %w", r.ID, err)
		}
		out = append(out, a)
	}
	return out, nil
}

// Advisory returns one stored advisory; ok is false if there is none.
func (m *Matching) Advisory(ctx context.Context, advisoryID string) (vuln.Advisory, bool, error) {
	doc, err := m.q.AdvisoryDoc(ctx, advisoryID)
	if errors.Is(err, pgx.ErrNoRows) {
		return vuln.Advisory{}, false, nil
	}
	if err != nil {
		return vuln.Advisory{}, false, fmt.Errorf("read advisory %s: %w", advisoryID, err)
	}
	a, err := vuln.ParseOSV(doc)
	if err != nil {
		return vuln.Advisory{}, false, fmt.Errorf("stored advisory %s: %w", advisoryID, err)
	}
	return a, true, nil
}

// Scope is the findings a reconciliation decides: those of one advisory,
// or those of some versions.
type Scope struct {
	AdvisoryID string
	VersionIDs []int64
}

// Reconcile makes the open OSV findings in scope exactly want: missing
// ones are opened (or reopened), and open ones not wanted are resolved,
// with reason(advisoryID). It returns what changed.
func (m *Matching) Reconcile(ctx context.Context, scope Scope, want []vuln.Finding, reason func(advisoryID string) string) ([]vuln.FindingChange, error) {
	open, err := m.openIn(ctx, scope)
	if err != nil {
		return nil, err
	}
	type key struct {
		advisory string
		version  int64
	}
	wanted := map[key]bool{}
	for _, f := range want {
		wanted[key{f.AdvisoryID, f.VersionID}] = true
	}
	var gone []vuln.Finding
	for _, f := range open {
		if !wanted[key{f.AdvisoryID, f.VersionID}] {
			gone = append(gone, f)
		}
	}
	opened, err := m.open(ctx, want)
	if err != nil {
		return nil, err
	}
	resolved, err := m.resolve(ctx, gone, reason)
	if err != nil {
		return nil, err
	}
	return append(opened, resolved...), nil
}

func (m *Matching) openIn(ctx context.Context, scope Scope) ([]vuln.Finding, error) {
	var rows []query.VulnFinding
	var err error
	if scope.AdvisoryID != "" {
		rows, err = m.q.OpenFindingsByAdvisory(ctx, query.OpenFindingsByAdvisoryParams{AdvisoryID: scope.AdvisoryID, Source: vuln.SourceOSV})
	} else {
		rows, err = m.q.OpenFindingsByVersions(ctx, query.OpenFindingsByVersionsParams{VersionIds: scope.VersionIDs, Source: vuln.SourceOSV})
	}
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	out := make([]vuln.Finding, len(rows))
	for i, r := range rows {
		out[i] = vuln.Finding{ID: postgres.ULID(r.ID), AdvisoryID: r.AdvisoryID, VersionID: r.VersionID, Package: r.PackagePurl, Version: r.Version}
	}
	return out, nil
}

func (m *Matching) open(ctx context.Context, want []vuln.Finding) ([]vuln.FindingChange, error) {
	want = slices.Clone(want)
	slices.SortFunc(want, func(a, b vuln.Finding) int {
		return cmp.Or(cmp.Compare(a.AdvisoryID, b.AdvisoryID), cmp.Compare(a.VersionID, b.VersionID))
	})
	now := ts(m.s.clk.Now())
	args := make([]query.OpenFindingParams, len(want))
	for i, f := range want {
		fid, err := postgres.UUID(m.ids.New())
		if err != nil {
			return nil, err //nolint:wrapcheck // Says what is wrong.
		}
		args[i] = query.OpenFindingParams{ID: fid, AdvisoryID: f.AdvisoryID, VersionID: f.VersionID, PackagePurl: f.Package, Version: f.Version, Source: vuln.SourceOSV, Now: now}
	}
	var out []vuln.FindingChange
	var firstErr error
	res := m.q.OpenFinding(ctx, args)
	res.QueryRow(func(i int, row query.OpenFindingRow, err error) {
		switch {
		case errors.Is(err, pgx.ErrNoRows): // Already open.
		case err != nil:
			firstErr = cmp.Or(firstErr, err)
		default:
			f := want[i]
			f.ID = postgres.ULID(row.ID)
			change := vuln.ChangeReopened
			if row.Created {
				change = vuln.ChangeCreated
			}
			out = append(out, vuln.FindingChange{Finding: f, Change: change})
		}
	})
	if err := cmp.Or(firstErr, res.Close()); err != nil {
		return nil, fmt.Errorf("open findings: %w", err)
	}
	return out, nil
}

func (m *Matching) resolve(ctx context.Context, gone []vuln.Finding, reason func(string) string) ([]vuln.FindingChange, error) {
	now := ts(m.s.clk.Now())
	args := make([]query.ResolveFindingParams, len(gone))
	for i, f := range gone {
		fid, err := postgres.UUID(f.ID)
		if err != nil {
			return nil, err //nolint:wrapcheck // Says what is wrong.
		}
		args[i] = query.ResolveFindingParams{ID: fid, Now: now, Reason: pgtype.Text{String: reason(f.AdvisoryID), Valid: true}}
	}
	var out []vuln.FindingChange
	var firstErr error
	res := m.q.ResolveFinding(ctx, args)
	res.QueryRow(func(i int, _ pgtype.UUID, err error) {
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			firstErr = cmp.Or(firstErr, err)
		default:
			out = append(out, vuln.FindingChange{Finding: gone[i], Change: vuln.ChangeResolved, Reason: reason(gone[i].AdvisoryID)})
		}
	})
	if err := cmp.Or(firstErr, res.Close()); err != nil {
		return nil, fmt.Errorf("resolve findings: %w", err)
	}
	return out, nil
}

// Reports reads findings in full, as they stand in this transaction, with
// their advisories: what a webhook says about them.
func (m *Matching) Reports(ctx context.Context, findingIDs []string) ([]vuln.Report, error) {
	ids := make([]pgtype.UUID, 0, len(findingIDs))
	for _, f := range findingIDs {
		u, err := postgres.UUID(f)
		if err != nil {
			return nil, fmt.Errorf("finding ID %q: %w", f, err)
		}
		ids = append(ids, u)
	}
	rows, err := m.q.FindingsByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	advisories := map[string]vuln.Advisory{}
	out := make([]vuln.Report, 0, len(rows))
	for _, r := range rows {
		a, ok := advisories[r.AdvisoryID]
		if !ok {
			if a, ok, err = m.Advisory(ctx, r.AdvisoryID); err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("finding %s: advisory %s is missing", postgres.ULID(r.ID), r.AdvisoryID)
			}
			advisories[r.AdvisoryID] = a
		}
		out = append(out, report(r.ID, r.VersionID, r.PackagePurl, r.Version, r.State, r.FirstSeenAt, r.ResolvedAt, r.ResolvedReason, a))
	}
	return out, nil
}
