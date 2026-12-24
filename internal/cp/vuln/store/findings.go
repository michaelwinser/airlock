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

// Scope is the findings a reconciliation decides: those of one source
// (vuln.SourceOSV if empty) and of one advisory, or of some versions.
type Scope struct {
	Source     string
	AdvisoryID string
	VersionIDs []int64
}

func (sc Scope) source() string {
	if sc.Source == "" {
		return vuln.SourceOSV
	}
	return sc.Source
}

// Reconcile makes the open findings in scope exactly want: missing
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
	opened, err := m.open(ctx, scope.source(), want)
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
		rows, err = m.q.OpenFindingsByAdvisory(ctx, query.OpenFindingsByAdvisoryParams{AdvisoryID: scope.AdvisoryID, Source: scope.source()})
	} else {
		rows, err = m.q.OpenFindingsByVersions(ctx, query.OpenFindingsByVersionsParams{VersionIds: scope.VersionIDs, Source: scope.source()})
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

func (m *Matching) open(ctx context.Context, source string, want []vuln.Finding) ([]vuln.FindingChange, error) {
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
		args[i] = query.OpenFindingParams{ID: fid, AdvisoryID: f.AdvisoryID, VersionID: f.VersionID, PackagePurl: f.Package, Version: f.Version, Source: source, Now: now}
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

// Reports reads finding groups in full, merged (vuln.Merge), as they
// stand in this transaction: what a webhook says about them.
func (m *Matching) Reports(ctx context.Context, groupIDs []string) ([]vuln.Report, error) {
	ids := make([]pgtype.UUID, 0, len(groupIDs))
	for _, g := range groupIDs {
		u, err := postgres.UUID(g)
		if err != nil {
			return nil, fmt.Errorf("finding ID %q: %w", g, err)
		}
		ids = append(ids, u)
	}
	merged, err := groupReports(ctx, m.q, ids)
	if err != nil {
		return nil, err
	}
	out := make([]vuln.Report, 0, len(groupIDs))
	for _, g := range groupIDs {
		r, ok := merged[g]
		if !ok {
			return nil, fmt.Errorf("finding group %s is missing", g)
		}
		out = append(out, r)
	}
	return out, nil
}

// Regroup brings the groups of versions' findings up to date (vuln.Group)
// and says how changes, matching's changes to those findings, changed
// the groups: a group that was not open and now is was created, and one
// that was open and now is not was resolved. A change keys its group, and
// names one changed member's advisory. Groups whose openness did not
// change, such as one a second advisory joined, are not reported.
func (m *Matching) Regroup(ctx context.Context, versionIDs []int64, changes []vuln.FindingChange) ([]vuln.FindingChange, error) {
	rows, err := m.q.VersionFindings(ctx, versionIDs)
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	keys := map[string]string{} // finding → group
	for start := 0; start < len(rows); {
		end := start
		var members []vuln.Member
		for ; end < len(rows) && rows[end].VersionID == rows[start].VersionID; end++ {
			r := rows[end]
			members = append(members, vuln.Member{FindingID: postgres.ULID(r.ID), IDs: append([]string{r.AdvisoryID}, r.Aliases...)})
		}
		for f, g := range vuln.Group(members) {
			keys[f] = g
		}
		start = end
	}
	if err := m.setGroups(ctx, rows, keys); err != nil {
		return nil, err
	}
	return groupChanges(rows, keys, changes), nil
}

func (m *Matching) setGroups(ctx context.Context, rows []query.VersionFindingsRow, keys map[string]string) error {
	var args []query.SetFindingGroupParams
	for _, r := range rows {
		f, g := postgres.ULID(r.ID), keys[postgres.ULID(r.ID)]
		if r.GroupID.Valid && postgres.ULID(r.GroupID) == g {
			continue
		}
		gid, err := postgres.UUID(g)
		if err != nil {
			return fmt.Errorf("group of %s: %w", f, err)
		}
		args = append(args, query.SetFindingGroupParams{ID: r.ID, GroupID: gid})
	}
	if len(args) == 0 {
		return nil
	}
	var firstErr error
	res := m.q.SetFindingGroup(ctx, args)
	res.Exec(func(_ int, err error) { firstErr = cmp.Or(firstErr, err) })
	if err := cmp.Or(firstErr, res.Close()); err != nil {
		return fmt.Errorf("group findings: %w", err)
	}
	return nil
}

func groupChanges(rows []query.VersionFindingsRow, keys map[string]string, changes []vuln.FindingChange) []vuln.FindingChange {
	byFinding := make(map[string]vuln.FindingChange, len(changes))
	for _, c := range changes {
		byFinding[c.ID] = c
	}
	type state struct {
		before, after bool
		changed       *vuln.FindingChange
	}
	groups := map[string]*state{}
	var order []string
	for _, r := range rows {
		f := postgres.ULID(r.ID)
		g := keys[f]
		st, ok := groups[g]
		if !ok {
			st = &state{}
			groups[g] = st
			order = append(order, g)
		}
		open := r.State == vuln.StateOpen
		st.after = st.after || open
		c, changed := byFinding[f]
		if !changed {
			st.before = st.before || open
			continue
		}
		st.before = st.before || c.Change == vuln.ChangeResolved // It was open before matching resolved it.
		if st.changed == nil {
			st.changed = &c
		}
	}
	var out []vuln.FindingChange
	for _, g := range order {
		st := groups[g]
		if st.changed == nil || st.before == st.after {
			continue
		}
		c := *st.changed
		c.ID = g
		c.Change = vuln.ChangeCreated
		if !st.after {
			c.Change = vuln.ChangeResolved
		}
		out = append(out, c)
	}
	return out
}

// Ungrouped reports whether any finding is not grouped yet: one from
// before migration 0012, which matching every version again groups.
func (s *Store) Ungrouped(ctx context.Context) (bool, error) {
	ok, err := query.New(s.pool).Ungrouped(ctx)
	if err != nil {
		return false, fmt.Errorf("read findings: %w", err)
	}
	return ok, nil
}

// StoreReported stores the advisories a report of source names, unless
// OSV, or another source, has stored them already (migration 0022).
func (m *Matching) StoreReported(ctx context.Context, source string, advisories []vuln.Advisory) error {
	if len(advisories) == 0 {
		return nil
	}
	now := ts(m.s.clk.Now())
	args := make([]query.UpsertReportedAdvisoryParams, len(advisories))
	for i, a := range advisories {
		u := upsertParams(a, now)
		args[i] = query.UpsertReportedAdvisoryParams{
			ID: u.ID, Modified: u.Modified, Published: u.Published, Summary: u.Summary, Severity: u.Severity,
			CvssScore: u.CvssScore, Aliases: u.Aliases, Doc: u.Doc, Now: now, Source: source,
		}
	}
	var firstErr error
	res := m.q.UpsertReportedAdvisory(ctx, args)
	res.Exec(func(_ int, err error) { firstErr = cmp.Or(firstErr, err) })
	if err := cmp.Or(firstErr, res.Close()); err != nil {
		return fmt.Errorf("store reported advisories: %w", err)
	}
	return nil
}
