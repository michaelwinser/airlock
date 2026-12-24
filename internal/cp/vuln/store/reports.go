package store

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/store/query"
)

var _ vuln.Reports = (*Store)(nil)

const (
	defaultLimit = 100
	maxLimit     = 500
)

// Findings implements vuln.Reports.
func (s *Store) Findings(ctx context.Context, f vuln.Filter, p vuln.Page) ([]vuln.Report, string, error) {
	limit := p.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	limit = min(limit, maxLimit)
	args := query.ListFindingsParams{
		Scoped: f.Scoped, VersionIds: f.VersionIDs, PackagePurl: f.Package, States: f.States,
		MinRank: int32(vuln.SeverityRank(f.Severity)), FirstPage: true, MaxRows: int32(limit + 1), //nolint:gosec // G115: limit is at most 500.
	}
	if len(args.States) == 0 {
		args.States = []string{vuln.StateOpen}
	}
	if args.VersionIds == nil {
		args.VersionIds = []int64{}
	}
	if p.Cursor != "" {
		rank, seen, fid, err := decodeCursor(p.Cursor)
		if err != nil {
			return nil, "", err
		}
		args.FirstPage, args.AfterRank, args.AfterSeen, args.AfterID = false, rank, ts(seen), fid
	}
	rows, err := query.New(s.pool).ListFindings(ctx, args)
	if err != nil {
		return nil, "", fmt.Errorf("read findings: %w", err)
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		next = encodeCursor(last.Rank, last.FirstSeenAt.Time, last.ID)
	}
	out := make([]vuln.Report, 0, len(rows))
	parsed := map[string]vuln.Advisory{}
	for _, r := range rows {
		a, ok := parsed[r.AdvisoryID]
		if !ok {
			if a, err = vuln.ParseOSV(r.Doc); err != nil {
				return nil, "", fmt.Errorf("stored advisory %s: %w", r.AdvisoryID, err)
			}
			parsed[r.AdvisoryID] = a
		}
		out = append(out, report(r.ID, r.VersionID, r.PackagePurl, r.Version, r.State, r.FirstSeenAt, r.ResolvedAt, r.ResolvedReason, a))
	}
	return out, next, nil
}

// Advisory implements vuln.Reports.
func (s *Store) Advisory(ctx context.Context, advisoryID string) (vuln.AdvisorySummary, []vuln.Report, bool, error) {
	q := query.New(s.pool)
	row, err := q.AdvisorySummary(ctx, advisoryID)
	if errors.Is(err, pgx.ErrNoRows) {
		return vuln.AdvisorySummary{}, nil, false, nil
	}
	if err != nil {
		return vuln.AdvisorySummary{}, nil, false, fmt.Errorf("read advisory %s: %w", advisoryID, err)
	}
	a, err := vuln.ParseOSV(row.Doc)
	if err != nil {
		return vuln.AdvisorySummary{}, nil, false, fmt.Errorf("stored advisory %s: %w", advisoryID, err)
	}
	open, err := q.OpenFindingsByAdvisory(ctx, query.OpenFindingsByAdvisoryParams{AdvisoryID: advisoryID, Source: vuln.SourceOSV})
	if err != nil {
		return vuln.AdvisorySummary{}, nil, false, fmt.Errorf("read findings of %s: %w", advisoryID, err)
	}
	resolved, err := q.ResolvedFindingsByAdvisory(ctx, query.ResolvedFindingsByAdvisoryParams{AdvisoryID: advisoryID, Source: vuln.SourceOSV})
	if err != nil {
		return vuln.AdvisorySummary{}, nil, false, fmt.Errorf("read findings of %s: %w", advisoryID, err)
	}
	reports := make([]vuln.Report, 0, len(open)+len(resolved))
	for _, r := range append(open, resolved...) {
		reports = append(reports, report(r.ID, r.VersionID, r.PackagePurl, r.Version, r.State, r.FirstSeenAt, r.ResolvedAt, r.ResolvedReason, a))
	}
	return summary(a), reports, true, nil
}

func report(fid pgtype.UUID, versionID int64, pkg, version, state string, first, resolved pgtype.Timestamptz, reason pgtype.Text, a vuln.Advisory) vuln.Report {
	return vuln.Report{
		Finding: vuln.Finding{ID: postgres.ULID(fid), AdvisoryID: a.ID, VersionID: versionID, Package: pkg, Version: version},
		State:   state, FirstSeen: first.Time.UTC(), ResolvedAt: resolved.Time.UTC(), Reason: reason.String,
		Advisory: summary(a), FixedIn: a.FixedIn(pkg, version),
	}
}

func summary(a vuln.Advisory) vuln.AdvisorySummary {
	return vuln.AdvisorySummary{
		ID: a.ID, Summary: a.Summary, Severity: a.Severity, CVSS: a.CVSS, Aliases: a.Aliases,
		Published: a.Published, Modified: a.Modified, Withdrawn: a.Withdrawn,
	}
}

func encodeCursor(rank int32, seen time.Time, fid pgtype.UUID) string {
	raw := strconv.Itoa(int(rank)) + "|" + strconv.FormatInt(seen.UnixNano(), 10) + "|" + postgres.ULID(fid)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeCursor(c string) (int32, time.Time, pgtype.UUID, error) {
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return 0, time.Time{}, pgtype.UUID{}, vuln.ErrBadCursor
	}
	f := strings.Split(string(raw), "|")
	if len(f) != 3 {
		return 0, time.Time{}, pgtype.UUID{}, vuln.ErrBadCursor
	}
	rank, err1 := strconv.ParseInt(f[0], 10, 32)
	ns, err2 := strconv.ParseInt(f[1], 10, 64)
	fid, err3 := postgres.UUID(f[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, time.Time{}, pgtype.UUID{}, vuln.ErrBadCursor
	}
	return int32(rank), time.Unix(0, ns).UTC(), fid, nil
}
