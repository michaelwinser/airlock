package store

import (
	"context"
	"fmt"
	"math"
	"slices"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/store/query"
	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// OpenAdvisories returns, per version, the advisories of its open
// findings, as policy rules see them (DESIGN §7.4). Every advisory of a
// group is there, so a rule matching any of a vulnerability's IDs or
// aliases sees it, with the status of the VEX statement in force for the
// vulnerability (DESIGN §7.6). Versions without open findings are absent.
func (s *Store) OpenAdvisories(ctx context.Context, versionIDs []int64) (map[int64][]rules.Advisory, error) {
	q := query.New(s.pool)
	rows, err := q.OpenAdvisoriesOf(ctx, versionIDs)
	if err != nil {
		return nil, fmt.Errorf("read advisories of %d versions: %w", len(versionIDs), err)
	}
	var pkgs []string
	groupIDs := map[pgtype.UUID][]string{} // every ID of each group's open advisories
	for _, r := range rows {
		groupIDs[r.GroupID] = append(append(groupIDs[r.GroupID], r.ID), r.Aliases...)
		if !slices.Contains(pkgs, r.PackagePurl) {
			pkgs = append(pkgs, r.PackagePurl)
		}
	}
	statements, err := activeVEX(ctx, q, pkgs)
	if err != nil {
		return nil, err
	}
	out := map[int64][]rules.Advisory{}
	for _, r := range rows {
		a := rules.Advisory{ID: r.ID, Aliases: r.Aliases, Severity: r.Severity, Withdrawn: r.Withdrawn}
		if a.Aliases == nil {
			a.Aliases = []string{}
		}
		if r.CvssScore.Valid {
			a.CVSS = math.Round(float64(r.CvssScore.Float32)*10) / 10 // stored as real; scores have one decimal
		}
		if st, ok := vuln.EffectiveVEX(statements, groupIDs[r.GroupID], r.PackagePurl, r.Version); ok {
			a.VEX = st.Status
		}
		if !slices.ContainsFunc(out[r.VersionID], func(b rules.Advisory) bool { return b.ID == a.ID }) {
			out[r.VersionID] = append(out[r.VersionID], a)
		}
	}
	return out, nil
}

// indexPage is how many advisories IndexAdvisories reads at a time.
const indexPage = 2000

// IndexAdvisories calls fn with every advisory that is not withdrawn, once
// per package it names in a day-one ecosystem, with what it says of that
// package: the snapshot's advisory index (DESIGN §7.4).
func (s *Store) IndexAdvisories(ctx context.Context, fn func(pkg string, a snapshot.IndexedAdvisory) error) error {
	q := query.New(s.pool)
	after := ""
	for {
		rows, err := q.LiveAdvisoriesAfter(ctx, query.LiveAdvisoriesAfterParams{After: after, Lim: indexPage})
		if err != nil {
			return fmt.Errorf("read advisories after %q: %w", after, err)
		}
		for _, r := range rows {
			if err := index(r, fn); err != nil {
				return err
			}
		}
		if len(rows) < indexPage {
			return nil
		}
		after = rows[len(rows)-1].ID
	}
}

func index(r query.LiveAdvisoriesAfterRow, fn func(string, snapshot.IndexedAdvisory) error) error {
	a, err := vuln.ParseOSV(r.Doc)
	if err != nil {
		return fmt.Errorf("advisory %s: %w", r.ID, err)
	}
	base := snapshot.IndexedAdvisory{ID: r.ID, Aliases: r.Aliases, Severity: r.Severity}
	if r.CvssScore.Valid {
		base.CVSS = math.Round(float64(r.CvssScore.Float32)*10) / 10
	}
	for _, af := range a.OSV.Affected {
		pkg, ok := vuln.PackageURL(af.Package.Ecosystem, af.Package.Name)
		if !ok {
			continue
		}
		e := base
		e.Package = vuln.Package(af)
		if len(e.Versions) == 0 && len(e.Ranges) == 0 {
			continue // Only GIT ranges: nothing a released version matches.
		}
		if err := fn(pkg, e); err != nil {
			return err
		}
	}
	return nil
}
