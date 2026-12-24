package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

const findingPrefix = "fnd_"

var (
	errNoAdvisory = fmt.Errorf("advisory %w", identity.ErrNotFound)
	errNoVuln     = errors.New("vulnerability data is off (vuln.enabled)")
)

// usersPerVersion caps the projects listed per affected version.
const usersPerVersion = 100

// ListFindings implements gen.StrictServerInterface.
func (s *server) ListFindings(ctx context.Context, req gen.ListFindingsRequestObject) (gen.ListFindingsResponseObject, error) {
	if s.reports == nil {
		return nil, &badRequest{errNoVuln}
	}
	f, err := s.findingFilter(ctx, req.Params)
	if err != nil {
		return nil, err
	}
	p, err := ledgerPage(req.Params.Cursor, req.Params.Limit)
	if err != nil {
		return nil, err
	}
	reports, next, err := s.reports.Findings(ctx, f, vuln.Page{Cursor: p.Cursor, Limit: p.Limit})
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	out := gen.ListFindings200JSONResponse{Items: make([]gen.Finding, 0, len(reports))}
	for _, r := range reports {
		out.Items = append(out.Items, finding(r))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return out, nil
}

// findingFilter turns the query into a filter: at most one of project,
// build and package scopes it.
func (s *server) findingFilter(ctx context.Context, q gen.ListFindingsParams) (vuln.Filter, error) {
	var f vuln.Filter
	scopes := 0
	for _, set := range []*string{q.Project, q.Build, q.Package} {
		if set != nil {
			scopes++
		}
	}
	if scopes > 1 {
		return f, &badRequest{errors.New("give at most one of project, build and package")}
	}
	if q.Severity != nil {
		if !q.Severity.Valid() {
			return f, &badRequest{fmt.Errorf("severity %q is not critical, high, medium or low", *q.Severity)}
		}
		f.Severity = string(*q.Severity)
	}
	if q.State != nil && !q.State.Valid() {
		return f, &badRequest{fmt.Errorf("state %q is not open, resolved or all", *q.State)}
	}
	if q.State != nil {
		switch *q.State {
		case gen.ListFindingsParamsStateAll:
			f.States = []string{vuln.StateOpen, vuln.StateResolved}
		default:
			f.States = []string{string(*q.State)}
		}
	}
	if q.Source != nil {
		f.Source = *q.Source
	}
	if q.NotAffected != nil {
		if !q.NotAffected.Valid() {
			return f, &badRequest{fmt.Errorf("not_affected %q is not hide or show", *q.NotAffected)}
		}
		f.NotAffected = *q.NotAffected == gen.Show
	}
	var err error
	switch {
	case q.Project != nil:
		f.Scoped = true
		f.VersionIDs, err = s.projectVersions(ctx, *q.Project)
	case q.Build != nil:
		f.Scoped = true
		f.VersionIDs, err = s.buildVersions(ctx, *q.Build)
	case q.Package != nil:
		f.Package = *q.Package
	}
	return f, err
}

func (s *server) projectVersions(ctx context.Context, ref string) ([]int64, error) {
	proj, err := s.project(ctx, ref)
	if err != nil {
		return nil, err
	}
	var ids []int64
	p := ledger.Page{Limit: identity.MaxPage}
	for {
		uses, next, err := s.ledger.ProjectUsage(ctx, proj.ID, p)
		if err != nil {
			return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
		}
		for _, u := range uses {
			ids = append(ids, u.VersionID)
		}
		if next == "" {
			return ids, nil
		}
		p.Cursor = next
	}
}

func (s *server) buildVersions(ctx context.Context, ref string) ([]int64, error) {
	b, err := s.build(ctx, ref)
	if err != nil {
		return nil, err
	}
	usage, err := s.ledger.Build(ctx, b.ID)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	ids := make([]int64, len(usage.Components))
	for i, c := range usage.Components {
		ids[i] = c.VersionID
	}
	return ids, nil
}

// GetAdvisory implements gen.StrictServerInterface.
func (s *server) GetAdvisory(ctx context.Context, req gen.GetAdvisoryRequestObject) (gen.GetAdvisoryResponseObject, error) {
	if s.reports == nil {
		return nil, &badRequest{errNoVuln}
	}
	a, findings, ok, err := s.reports.Advisory(ctx, req.Advisory)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	if !ok {
		return nil, errNoAdvisory
	}
	out := gen.GetAdvisory200JSONResponse{Advisory: advisorySummary(a), Affected: make([]gen.AffectedVersion, 0, len(findings))}
	for _, f := range findings {
		uses, _, err := s.ledger.PackageUsers(ctx, f.Package, f.Version, ledger.Page{Limit: usersPerVersion})
		if err != nil {
			return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
		}
		out.Affected = append(out.Affected, gen.AffectedVersion{Finding: finding(f), Users: usageList(uses, "").Items})
	}
	return out, nil
}

func finding(r vuln.Report) gen.Finding {
	g := gen.Finding{
		Id: findingPrefix + r.ID, Advisory: advisorySummary(r.Advisory), Purl: r.Package, Version: r.Version,
		FixedIn: optionalString(r.FixedIn), State: gen.FindingState(r.State), FirstSeenAt: r.FirstSeen,
		ResolvedAt: optionalTime(r.ResolvedAt), AlsoKnownAs: r.AlsoKnownAs, Summary: r.Summary,
	}
	if len(r.Sources) > 0 {
		g.Sources = &r.Sources
	}
	g.Vex = findingVEX(r.VEX)
	if g.AlsoKnownAs == nil {
		g.AlsoKnownAs = []string{}
	}
	if r.Reason != "" {
		reason := gen.FindingResolvedReason(r.Reason)
		g.ResolvedReason = &reason
	}
	return g
}

func advisorySummary(a vuln.AdvisorySummary) gen.AdvisorySummary {
	g := gen.AdvisorySummary{
		Id: a.ID, Summary: a.Summary, Severity: gen.AdvisorySummarySeverity(a.Severity), Aliases: a.Aliases,
		PublishedAt: optionalTime(a.Published), ModifiedAt: optionalTime(a.Modified), WithdrawnAt: optionalTime(a.Withdrawn),
	}
	if g.Aliases == nil {
		g.Aliases = []string{}
	}
	if a.CVSS != nil {
		score := float32(*a.CVSS)
		g.CvssScore = &score
	}
	return g
}

// WebhookEvent encodes a finding event as the API's WebhookEvent, so a
// webhook says what GET /v1/findings would.
func WebhookEvent(id, eventType string, at time.Time, r vuln.Report) ([]byte, error) {
	f := finding(r)
	b, err := json.Marshal(gen.WebhookEvent{Id: id, Type: gen.WebhookEventType(eventType), OccurredAt: at.UTC(), Finding: &f})
	if err != nil {
		return nil, fmt.Errorf("encode webhook event: %w", err)
	}
	return b, nil
}

// ingestPath is where reports are sent; its bodies may be larger.
const ingestPath = "/v1/findings:ingest"

// IngestFindings implements gen.StrictServerInterface.
func (s *server) IngestFindings(ctx context.Context, req gen.IngestFindingsRequestObject) (gen.IngestFindingsResponseObject, error) {
	if s.ingest == nil {
		return nil, &badRequest{errNoVuln}
	}
	if !req.Params.Format.Valid() {
		return nil, &badRequest{fmt.Errorf("format %q is not osv, cyclonedx or sarif", req.Params.Format)}
	}
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, &badRequest{fmt.Errorf("the report is larger than %d bytes", tooBig.Limit)}
		}
		return nil, fmt.Errorf("read report: %w", err)
	}
	got, err := s.ingest.Ingest(ctx, actor(ctx), req.Params.Source, string(req.Params.Format), raw)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.IngestFindings200JSONResponse{Source: req.Params.Source, Versions: got.Versions, Opened: got.Opened, Resolved: got.Resolved}, nil
}
