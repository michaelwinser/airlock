package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/store/query"
)

// InsertVEX records a statement in the matching transaction.
func (m *Matching) InsertVEX(ctx context.Context, s vuln.VEX) (vuln.VEX, error) {
	id, err := postgres.UUID(m.ids.New())
	if err != nil {
		return vuln.VEX{}, err //nolint:wrapcheck // Says what is wrong.
	}
	row, err := m.q.InsertVEX(ctx, query.InsertVEXParams{
		ID: id, Advisory: s.Advisory, PackagePurl: s.Package, Versions: s.Versions, Status: s.Status,
		Justification: s.Justification, Detail: s.Detail, Author: s.Author, Source: s.Source, Now: ts(m.s.clk.Now()),
	})
	if err != nil {
		return vuln.VEX{}, fmt.Errorf("record VEX statement: %w", err)
	}
	return vexOut(row), nil
}

// ReplaceReported records a statement a report made, unless the source's
// statement of the same vulnerability and versions says the same; one
// that differs is revoked first. It returns the statement in force.
func (m *Matching) ReplaceReported(ctx context.Context, s vuln.VEX) (vuln.VEX, error) {
	old, err := m.q.ActiveReportedVEX(ctx, query.ActiveReportedVEXParams{Source: s.Source, Advisory: s.Advisory, PackagePurl: s.Package, Versions: s.Versions})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return vuln.VEX{}, fmt.Errorf("read VEX statements: %w", err)
	case old.Status == s.Status && old.Justification == s.Justification && old.Detail == s.Detail:
		return vexOut(old), nil
	default:
		if _, err := m.q.RevokeReportedVEX(ctx, query.RevokeReportedVEXParams{
			Now: ts(m.s.clk.Now()), Source: s.Source, Advisory: s.Advisory, PackagePurl: s.Package, Versions: s.Versions,
		}); err != nil {
			return vuln.VEX{}, fmt.Errorf("replace VEX statement: %w", err)
		}
	}
	return m.InsertVEX(ctx, s)
}

// RevokeUnstated ends source's statements of the versions a report names
// (package@version) other than keep (IDs), which the report still makes.
func (m *Matching) RevokeUnstated(ctx context.Context, source string, named, keep []string) error {
	uuids := make([]pgtype.UUID, 0, len(keep))
	for _, id := range keep {
		u, err := vexUUID(id)
		if err != nil {
			return fmt.Errorf("VEX statement %s: %w", id, err)
		}
		uuids = append(uuids, u)
	}
	if _, err := m.q.RevokeUnstatedVEX(ctx, query.RevokeUnstatedVEXParams{Now: ts(m.s.clk.Now()), Source: source, Named: named, Keep: uuids}); err != nil {
		return fmt.Errorf("revoke VEX statements %s no longer makes: %w", source, err)
	}
	return nil
}

// RevokeVEX ends a statement in force; ok is false if there is none.
func (m *Matching) RevokeVEX(ctx context.Context, id, by string) (vuln.VEX, bool, error) {
	u, err := vexUUID(id)
	if err != nil {
		return vuln.VEX{}, false, nil //nolint:nilerr // Not an ID this API gave: there is no such statement.
	}
	row, err := m.q.RevokeVEX(ctx, query.RevokeVEXParams{ID: u, By: by, Now: ts(m.s.clk.Now())})
	if errors.Is(err, pgx.ErrNoRows) {
		return vuln.VEX{}, false, nil
	}
	if err != nil {
		return vuln.VEX{}, false, fmt.Errorf("revoke VEX statement: %w", err)
	}
	return vexOut(row), true, nil
}

// VEXStatements returns statements, newest first (at most 1000): those
// in force, or all; of one package, or every.
func (s *Store) VEXStatements(ctx context.Context, all bool, pkg string) ([]vuln.VEX, error) {
	rows, err := query.New(s.pool).ListVEX(ctx, query.ListVEXParams{AllStates: all, PackagePurl: pkg})
	if err != nil {
		return nil, fmt.Errorf("list VEX statements: %w", err)
	}
	out := make([]vuln.VEX, len(rows))
	for i, r := range rows {
		out[i] = vexOut(r)
	}
	return out, nil
}

// VEXStatement returns one statement; ok is false if there is none.
func (s *Store) VEXStatement(ctx context.Context, id string) (vuln.VEX, bool, error) {
	u, err := vexUUID(id)
	if err != nil {
		return vuln.VEX{}, false, nil //nolint:nilerr // Not an ID this API gave: there is no such statement.
	}
	row, err := query.New(s.pool).VEXStatement(ctx, u)
	if errors.Is(err, pgx.ErrNoRows) {
		return vuln.VEX{}, false, nil
	}
	if err != nil {
		return vuln.VEX{}, false, fmt.Errorf("read VEX statement: %w", err)
	}
	return vexOut(row), true, nil
}

// activeVEX returns the statements in force for pkgs, newest first.
func activeVEX(ctx context.Context, q *query.Queries, pkgs []string) ([]vuln.VEX, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	rows, err := q.ActiveVEXFor(ctx, pkgs)
	if err != nil {
		return nil, fmt.Errorf("read VEX statements: %w", err)
	}
	out := make([]vuln.VEX, len(rows))
	for i, r := range rows {
		out[i] = vexOut(r)
	}
	return out, nil
}

// applyVEX sets each report's statement in force, if any.
func applyVEX(ctx context.Context, q *query.Queries, reports map[string]vuln.Report) error {
	var pkgs []string
	for _, r := range reports {
		if !slices.Contains(pkgs, r.Package) {
			pkgs = append(pkgs, r.Package)
		}
	}
	statements, err := activeVEX(ctx, q, pkgs)
	if err != nil || len(statements) == 0 {
		return err
	}
	for g, r := range reports {
		ids := append([]string{r.Advisory.ID}, r.AlsoKnownAs...)
		if st, ok := vuln.EffectiveVEX(statements, ids, r.Package, r.Version); ok {
			r.VEX = &st
			reports[g] = r
		}
	}
	return nil
}

func vexUUID(id string) (pgtype.UUID, error) {
	return postgres.UUID(strings.TrimPrefix(id, vuln.VEXPrefix)) //nolint:wrapcheck // The caller reports no such statement.
}

func vexOut(r query.VulnVexStatement) vuln.VEX {
	return vuln.VEX{
		ID: vuln.VEXPrefix + postgres.ULID(r.ID), Advisory: r.Advisory, Package: r.PackagePurl, Versions: r.Versions,
		Status: r.Status, Justification: r.Justification, Detail: r.Detail, Author: r.Author, Source: r.Source,
		CreatedAt: r.CreatedAt.Time.UTC(), RevokedAt: r.RevokedAt.Time.UTC(), RevokedBy: r.RevokedBy.String,
	}
}
