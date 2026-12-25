package store

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/cp/reports"
	"github.com/michaelwinser/airlock/internal/cp/reports/store/query"
)

// day is a calendar day.
const day = 24 * time.Hour

// maxWindow is the longest window a report covers.
const maxWindow = 366 * day

// entry is one report: what it is, its default window and how it runs.
type entry struct {
	reports.Info
	window  time.Duration // default window; 0 if the report has none
	columns []reports.Column
	run     func(ctx context.Context, q *query.Queries, a args) ([][]any, error)
}

// args are a report's resolved parameters.
type args struct {
	project      pgtype.UUID
	since, until time.Time // UTC days; until is the last day, inclusive
	now          time.Time
}

var (
	pProject = reports.ParamProject
	pSince   = reports.ParamSince
	pUntil   = reports.ParamUntil
)

func col(name, typ, desc string) reports.Column {
	return reports.Column{Name: name, Type: typ, Description: desc}
}

var reportList = []entry{
	{
		Info: reports.Info{
			Name: "usage-by-ecosystem", Title: "Usage by project and ecosystem", Params: []string{pProject, pSince},
			Description: "Per project and ecosystem, the packages and versions it used, of those it fetched on or after since (default the last 30 days).",
		},
		window: 30 * day,
		columns: []reports.Column{
			col("project", reports.TypeString, ""), col("ecosystem", reports.TypeString, ""),
			col("packages", reports.TypeInteger, "distinct packages"), col("versions", reports.TypeInteger, "distinct versions"),
			col("last_seen", reports.TypeTime, "the newest fetch"),
		},
		run: runUsage,
	},
	{
		Info: reports.Info{
			Name: "version-drift", Title: "Version drift", Params: []string{pProject, pSince},
			Description: "Packages used in more than one version, or not in their newest known release (by publish time, which the releases job reads), among those fetched on or after since (default the last 90 days). projects_behind counts projects that did not use the newest.",
		},
		window: 90 * day,
		columns: []reports.Column{
			col("purl", reports.TypeString, ""), col("ecosystem", reports.TypeString, ""),
			col("versions_in_use", reports.TypeInteger, ""), col("versions", reports.TypeList, ""),
			col("latest_known", reports.TypeString, "empty when no publish time is known"),
			col("projects", reports.TypeInteger, ""), col("projects_behind", reports.TypeInteger, ""),
		},
		run: runDrift,
	},
	{
		Info: reports.Info{
			Name: "pending-age", Title: "Pending queue age", Params: nil,
			Description: "Versions waiting for approval or a requirement, oldest first, with how long they have waited.",
		},
		columns: []reports.Column{
			col("decision", reports.TypeString, ""), col("purl", reports.TypeString, ""), col("ecosystem", reports.TypeString, ""),
			col("version", reports.TypeString, ""), col("pending_since", reports.TypeTime, ""),
			col("age_hours", reports.TypeInteger, "whole hours"), col("rules", reports.TypeList, "the rules that matched"),
		},
		run: runPending,
	},
	{
		Info: reports.Info{
			Name: "exposure", Title: "Exposure over time", Params: []string{pProject, pSince, pUntil},
			Description: "Per day (UTC, default the last 30), the open findings in versions that projects had fetched by the end of that day, counted once per vulnerability (finding group). Findings as stored: VEX statements are not applied.",
		},
		window: 30 * day,
		columns: []reports.Column{
			col("day", reports.TypeDate, ""), col("open_findings", reports.TypeInteger, ""),
			col("critical", reports.TypeInteger, ""), col("high", reports.TypeInteger, ""),
			col("projects", reports.TypeInteger, "projects exposed"), col("versions", reports.TypeInteger, "versions affected"),
		},
		run: runExposure,
	},
	{
		Info: reports.Info{
			Name: "license-inventory", Title: "License inventory", Params: []string{pProject, pSince},
			Description: "Per declared license, the packages and versions in use (fetched on or after since, default the last 90 days) and the projects using them. Licenses are as each registry declares them per version, read by the releases job: npm, Cargo and RubyGems; PyPI and Go versions show as unknown, as do versions not yet read.",
		},
		window: 90 * day,
		columns: []reports.Column{
			col("license", reports.TypeString, "as declared, usually an SPDX expression; unknown when not known"),
			col("ecosystems", reports.TypeList, ""), col("packages", reports.TypeInteger, ""),
			col("versions", reports.TypeInteger, ""), col("projects", reports.TypeInteger, ""),
		},
		run: runLicenses,
	},
	{
		Info: reports.Info{
			Name: "blocked-fetches", Title: "Blocked fetches", Params: []string{pProject, pSince},
			Description: "Fetches the edges refused (401 or 403) on or after since (default the last 7 days), from the hot ledger, with the version's decision now, which can differ from when it was refused. reason is a best reading: 401 is no valid identity; a version denied or pending now was most likely refused by policy; otherwise the project was not registered, or the version was decided otherwise then.",
		},
		window: 7 * day,
		columns: []reports.Column{
			col("project", reports.TypeString, ""), col("ecosystem", reports.TypeString, ""), col("purl", reports.TypeString, ""),
			col("version", reports.TypeString, ""), col("status", reports.TypeInteger, ""), col("fetches", reports.TypeInteger, ""),
			col("last_at", reports.TypeTime, ""), col("decision_now", reports.TypeString, "empty when undecided"),
			col("rules_now", reports.TypeList, ""), col("reason", reports.TypeString, ""),
		},
		run: runBlocked,
	},
}

// Catalog implements reports.Service.
func (s *Store) Catalog() []reports.Info {
	out := make([]reports.Info, len(reportList))
	for i, e := range reportList {
		out[i] = e.Info
	}
	return out
}

// Report implements reports.Service.
func (s *Store) Report(ctx context.Context, name string, p reports.Params) (reports.Report, error) {
	i := slices.IndexFunc(reportList, func(e entry) bool { return e.Name == name })
	if i < 0 {
		return reports.Report{}, fmt.Errorf("report %q: %w (GET /v1/reports lists them)", name, reports.ErrNotFound)
	}
	e := reportList[i]
	if err := refuseParams(e, p); err != nil {
		return reports.Report{}, err
	}
	now := s.opts.Clock.Now().UTC()
	a := args{now: now}
	out := reports.Report{Info: e.Info, GeneratedAt: now, Columns: e.columns}
	q := query.New(s.opts.Pool)
	if p.Project != "" {
		proj, err := s.project(ctx, q, p.Project)
		if err != nil {
			return reports.Report{}, err
		}
		a.project, out.Project = proj.ID, proj.Path
	}
	if e.window > 0 {
		var err error
		if a.since, a.until, err = window(p, now, e.window); err != nil {
			return reports.Report{}, err
		}
		out.Since, out.Until = a.since, a.until
	}
	rows, err := e.run(ctx, q, a)
	if err != nil {
		return reports.Report{}, fmt.Errorf("report %s: %w", name, err)
	}
	if rows == nil {
		rows = [][]any{}
	}
	out.Rows = rows
	return out, nil
}

func refuseParams(e entry, p reports.Params) error {
	for _, given := range []struct {
		name string
		set  bool
	}{{pProject, p.Project != ""}, {pSince, !p.Since.IsZero()}, {pUntil, !p.Until.IsZero()}} {
		if given.set && !slices.Contains(e.Params, given.name) {
			return &reports.InvalidError{Reason: fmt.Sprintf("report %s does not take %s", e.Name, given.name)}
		}
	}
	return nil
}

// window resolves since and until to UTC days.
func window(p reports.Params, now time.Time, def time.Duration) (time.Time, time.Time, error) {
	until := truncDay(now)
	if !p.Until.IsZero() {
		until = truncDay(p.Until)
	}
	since := until.Add(-def + day)
	if !p.Since.IsZero() {
		since = truncDay(p.Since)
	}
	switch {
	case since.After(until):
		return time.Time{}, time.Time{}, &reports.InvalidError{Reason: "since is after until"}
	case until.Sub(since) > maxWindow:
		return time.Time{}, time.Time{}, &reports.InvalidError{Reason: "a report covers at most 366 days"}
	}
	return since, until, nil
}

func truncDay(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

func runUsage(ctx context.Context, q *query.Queries, a args) ([][]any, error) {
	rows, err := q.ReportUsageByEcosystem(ctx, query.ReportUsageByEcosystemParams{Since: ts(a.since), ProjectID: a.project})
	if err != nil {
		return nil, err //nolint:wrapcheck // Report wraps it.
	}
	out := make([][]any, len(rows))
	for i, r := range rows {
		out[i] = []any{r.Project, r.Ecosystem, r.Packages, r.Versions, r.LastSeen.Time}
	}
	return out, nil
}

func runDrift(ctx context.Context, q *query.Queries, a args) ([][]any, error) {
	rows, err := q.ReportVersionDrift(ctx, query.ReportVersionDriftParams{Since: ts(a.since), ProjectID: a.project})
	if err != nil {
		return nil, err //nolint:wrapcheck // Report wraps it.
	}
	out := make([][]any, len(rows))
	for i, r := range rows {
		out[i] = []any{r.Purl, r.Ecosystem, r.VersionsInUse, r.Versions, r.LatestKnown, r.Projects, r.ProjectsBehind}
	}
	return out, nil
}

func runPending(ctx context.Context, q *query.Queries, a args) ([][]any, error) {
	rows, err := q.ReportPendingAge(ctx)
	if err != nil {
		return nil, err //nolint:wrapcheck // Report wraps it.
	}
	out := make([][]any, len(rows))
	for i, r := range rows {
		age := int64(a.now.Sub(r.StateSince.Time) / time.Hour)
		out[i] = []any{"d_" + postgres.ULID(r.ID), r.Purl, r.Ecosystem, r.Version, r.StateSince.Time, age, r.Rules}
	}
	return out, nil
}

func runExposure(ctx context.Context, q *query.Queries, a args) ([][]any, error) {
	rows, err := q.ReportExposure(ctx, query.ReportExposureParams{
		Since: pgtype.Date{Time: a.since, Valid: true}, Until: pgtype.Date{Time: a.until, Valid: true}, ProjectID: a.project,
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // Report wraps it.
	}
	out := make([][]any, len(rows))
	for i, r := range rows {
		out[i] = []any{r.Day.Time, r.OpenFindings, r.Critical, r.High, r.Projects, r.Versions}
	}
	return out, nil
}

func runBlocked(ctx context.Context, q *query.Queries, a args) ([][]any, error) {
	rows, err := q.ReportBlockedFetches(ctx, query.ReportBlockedFetchesParams{Since: ts(a.since), ProjectID: a.project})
	if err != nil {
		return nil, err //nolint:wrapcheck // Report wraps it.
	}
	out := make([][]any, len(rows))
	for i, r := range rows {
		out[i] = []any{r.Project, r.Ecosystem, r.Purl, r.Version, int64(r.Status), r.Fetches, r.LastAt.Time, r.DecisionNow, r.RulesNow, blockedReason(r)}
	}
	return out, nil
}

func runLicenses(ctx context.Context, q *query.Queries, a args) ([][]any, error) {
	rows, err := q.ReportLicenseInventory(ctx, query.ReportLicenseInventoryParams{Since: ts(a.since), ProjectID: a.project})
	if err != nil {
		return nil, err //nolint:wrapcheck // Report wraps it.
	}
	out := make([][]any, len(rows))
	for i, r := range rows {
		license := r.License
		if license == "" {
			license = "unknown"
		}
		out[i] = []any{license, r.Ecosystems, r.Packages, r.Versions, r.Projects}
	}
	return out, nil
}

func blockedReason(r query.ReportBlockedFetchesRow) string {
	switch {
	case r.Status == 401:
		return "no valid identity"
	case r.DecisionNow == "denied":
		return "denied by policy"
	case r.DecisionNow == "pending":
		return "pending approval or a requirement"
	case r.Purl == "":
		return "refused before the request was classified (identity or registration)"
	}
	return "not refused by policy now: an unregistered project, or decided otherwise then"
}
