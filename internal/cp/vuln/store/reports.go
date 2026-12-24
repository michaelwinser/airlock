package store

import (
	"cmp"
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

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

// Findings implements vuln.Reports: a page of finding groups, each
// merged into one report (vuln.Merge).
func (s *Store) Findings(ctx context.Context, f vuln.Filter, p vuln.Page) ([]vuln.Report, string, error) {
	limit := p.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	limit = min(limit, maxLimit)
	args := query.ListFindingGroupsParams{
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
		rank, seen, gid, err := decodeCursor(p.Cursor)
		if err != nil {
			return nil, "", err
		}
		args.FirstPage, args.AfterRank, args.AfterSeen, args.AfterID = false, rank, ts(seen), gid
	}
	q := query.New(s.pool)
	rows, err := q.ListFindingGroups(ctx, args)
	if err != nil {
		return nil, "", fmt.Errorf("read findings: %w", err)
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		next = encodeCursor(last.Rank, last.FirstSeenAt.Time, last.GroupID)
	}
	groups := make([]pgtype.UUID, len(rows))
	for i, r := range rows {
		groups[i] = r.GroupID
	}
	merged, err := groupReports(ctx, q, groups)
	if err != nil {
		return nil, "", err
	}
	out := make([]vuln.Report, 0, len(rows))
	for _, g := range groups {
		if r, ok := merged[postgres.ULID(g)]; ok {
			out = append(out, r)
		}
	}
	return out, next, nil
}

// Advisory implements vuln.Reports.
func (s *Store) Advisory(ctx context.Context, name string) (vuln.AdvisorySummary, []vuln.Report, bool, error) {
	q := query.New(s.pool)
	named, err := q.AdvisoriesNamed(ctx, name)
	if err != nil {
		return vuln.AdvisorySummary{}, nil, false, fmt.Errorf("read advisory %s: %w", name, err)
	}
	if len(named) == 0 {
		return vuln.AdvisorySummary{}, nil, false, nil
	}
	ids := make([]string, len(named))
	summaries := make([]vuln.AdvisorySummary, len(named))
	for i, r := range named {
		a, err := vuln.ParseOSV(r.Doc)
		if err != nil {
			return vuln.AdvisorySummary{}, nil, false, fmt.Errorf("stored advisory %s: %w", r.ID, err)
		}
		ids[i], summaries[i] = r.ID, summary(a)
	}
	// The advisory with this ID, if there is one; else the best of those
	// with it as an alias.
	slices.SortFunc(summaries, func(a, b vuln.AdvisorySummary) int {
		return cmp.Or(-cmp.Compare(has(a.ID == name), has(b.ID == name)), vuln.CompareAdvisories(a, b))
	})
	groups, err := q.GroupsOfAdvisories(ctx, ids)
	if err != nil {
		return vuln.AdvisorySummary{}, nil, false, fmt.Errorf("read findings of %s: %w", name, err)
	}
	merged, err := groupReports(ctx, q, groups)
	if err != nil {
		return vuln.AdvisorySummary{}, nil, false, err
	}
	reports := make([]vuln.Report, 0, len(merged))
	for _, r := range merged {
		reports = append(reports, r)
	}
	// Open first, oldest first; then resolved, most recently first.
	slices.SortFunc(reports, func(a, b vuln.Report) int {
		if a.State != b.State {
			return -cmp.Compare(has(a.State == vuln.StateOpen), has(b.State == vuln.StateOpen))
		}
		return cmp.Or(a.FirstSeen.Compare(b.FirstSeen), -a.ResolvedAt.Compare(b.ResolvedAt), cmp.Compare(a.ID, b.ID))
	})
	return summaries[0], reports, true, nil
}

// groupReports reads the members of groups and merges each group into
// one report, keyed by group ID.
func groupReports(ctx context.Context, q *query.Queries, groups []pgtype.UUID) (map[string]vuln.Report, error) {
	if len(groups) == 0 {
		return map[string]vuln.Report{}, nil
	}
	rows, err := q.GroupMembers(ctx, groups)
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	parsed := map[string]vuln.Advisory{}
	members := map[string][]vuln.Report{}
	var order []string
	for _, r := range rows {
		a, ok := parsed[r.AdvisoryID]
		if !ok {
			if a, err = vuln.ParseOSV(r.Doc); err != nil {
				return nil, fmt.Errorf("stored advisory %s: %w", r.AdvisoryID, err)
			}
			parsed[r.AdvisoryID] = a
		}
		g := postgres.ULID(r.ID)
		if r.GroupID.Valid {
			g = postgres.ULID(r.GroupID)
		}
		if _, ok := members[g]; !ok {
			order = append(order, g)
		}
		members[g] = append(members[g], report(r.ID, r.VersionID, r.PackagePurl, r.Version, r.State, r.FirstSeenAt, r.ResolvedAt, r.ResolvedReason, a))
	}
	out := make(map[string]vuln.Report, len(order))
	for _, g := range order {
		out[g] = vuln.Merge(g, members[g])
	}
	return out, nil
}

func has(b bool) int {
	if b {
		return 1
	}
	return 0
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
