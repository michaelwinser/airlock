package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/git-pkgs/purl"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

const buildPrefix = "bld_"

var errNoBuild = fmt.Errorf("build %w", identity.ErrNotFound)

// ListPackageUsers implements gen.StrictServerInterface.
func (s *server) ListPackageUsers(ctx context.Context, req gen.ListPackageUsersRequestObject) (gen.ListPackageUsersResponseObject, error) {
	pkg, version, err := splitPURL(req.Purl)
	if err != nil {
		return nil, err
	}
	p, err := ledgerPage(req.Params.Cursor, req.Params.Limit)
	if err != nil {
		return nil, err
	}
	uses, next, err := s.ledger.PackageUsers(ctx, pkg, version, p)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.ListPackageUsers200JSONResponse(usageList(uses, next)), nil
}

// splitPURL returns the versionless package URL, as the edge's
// classifiers write it, and the version, if any.
func splitPURL(s string) (pkg, version string, err error) {
	p, perr := purl.Parse(s)
	if perr != nil || p.Type == "" || p.Name == "" {
		return "", "", &badRequest{fmt.Errorf("%q is not a package URL, such as pkg:npm/lodash or pkg:npm/lodash@4.17.21", s)}
	}
	return purl.New(p.Type, p.Namespace, p.Name, "", nil).String(), p.Version, nil
}

// ListProjectUsage implements gen.StrictServerInterface.
func (s *server) ListProjectUsage(ctx context.Context, req gen.ListProjectUsageRequestObject) (gen.ListProjectUsageResponseObject, error) {
	proj, err := s.project(ctx, req.Project)
	if err != nil {
		return nil, err
	}
	p, err := ledgerPage(req.Params.Cursor, req.Params.Limit)
	if err != nil {
		return nil, err
	}
	uses, next, err := s.ledger.ProjectUsage(ctx, proj.ID, p)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.ListProjectUsage200JSONResponse(usageList(uses, next)), nil
}

// ListProjectBuilds implements gen.StrictServerInterface.
func (s *server) ListProjectBuilds(ctx context.Context, req gen.ListProjectBuildsRequestObject) (gen.ListProjectBuildsResponseObject, error) {
	proj, err := s.project(ctx, req.Project)
	if err != nil {
		return nil, err
	}
	p, err := ledgerPage(req.Params.Cursor, req.Params.Limit)
	if err != nil {
		return nil, err
	}
	builds, next, err := s.ledger.Builds(ctx, proj.ID, p)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	out := gen.ListProjectBuilds200JSONResponse{Items: make([]gen.Build, 0, len(builds))}
	for _, b := range builds {
		out.Items = append(out.Items, build(identity.Build{ID: b.ID, ProjectID: proj.ID, Project: proj.Path, Name: b.Name}, b))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return out, nil
}

// GetBuild implements gen.StrictServerInterface.
func (s *server) GetBuild(ctx context.Context, req gen.GetBuildRequestObject) (gen.GetBuildResponseObject, error) {
	b, err := s.build(ctx, req.Build)
	if err != nil {
		return nil, err
	}
	usage, err := s.ledger.Build(ctx, b.ID)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return buildDetail(b, usage), nil
}

// project resolves a project reference: prj_ID or path.
// build resolves a build's ID (bld_…) or identity (project~build).
func (s *server) build(ctx context.Context, ref string) (identity.Build, error) {
	if rest, ok := strings.CutPrefix(ref, buildPrefix); ok {
		found, err := s.identity.BuildsByIDs(ctx, []string{rest})
		if err != nil {
			return identity.Build{}, err //nolint:wrapcheck // Mapped to a problem by classify.
		}
		if b, ok := found[rest]; ok {
			return b, nil
		}
		return identity.Build{}, errNoBuild
	}
	id, err := shared.Parse(ref)
	if err != nil || id.Build == "" {
		return identity.Build{}, &badRequest{fmt.Errorf("%q is neither a build ID (bld_…) nor project~build", ref)}
	}
	b, err := s.identity.BuildByName(ctx, id)
	return b, err //nolint:wrapcheck // Mapped to a problem by classify.
}

func (s *server) project(ctx context.Context, ref string) (identity.Project, error) {
	if rest, ok := strings.CutPrefix(ref, projectPrefix); ok {
		return s.identity.ProjectByID(ctx, rest) //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return s.identity.ProjectByPath(ctx, ref) //nolint:wrapcheck // Mapped to a problem by classify.
}

func ledgerPage(cursor *string, limitParam *int) (ledger.Page, error) {
	p := ledger.Page{Limit: defaultLimit}
	if cursor != nil {
		p.Cursor = *cursor
	}
	if limitParam != nil {
		p.Limit = *limitParam
	}
	if p.Limit < 1 || p.Limit > identity.MaxPage {
		return ledger.Page{}, &badRequest{errors.New("limit must be between 1 and 500")}
	}
	return p, nil
}

func usageList(uses []ledger.Use, next string) gen.UsageList {
	out := gen.UsageList{Items: make([]gen.Usage, 0, len(uses))}
	for _, u := range uses {
		g := gen.Usage{
			Project: gen.ProjectRefName{Id: projectPrefix + u.ProjectID, Path: u.Project},
			Purl:    u.Package, Version: u.Version, FirstSeen: u.FirstSeen, LastSeen: u.LastSeen, BuildCount: u.Builds,
		}
		if u.LastBuild != nil {
			g.LastBuild = &gen.BuildRef{Id: buildPrefix + u.LastBuild.ID, Name: u.LastBuild.Name}
		}
		out.Items = append(out.Items, g)
	}
	if next != "" {
		out.NextCursor = &next
	}
	return out
}

func build(b identity.Build, u ledger.BuildUsage) gen.Build {
	g := gen.Build{
		Id: buildPrefix + b.ID, Name: b.Name, Identity: b.String(),
		Project: gen.ProjectRefName{Id: projectPrefix + b.ProjectID, Path: b.Project}, Versions: u.Versions,
	}
	if u.Versions > 0 {
		g.FirstAt, g.LastAt = timePtr(u.FirstAt), timePtr(u.LastAt)
	}
	if m := b.Metadata; m != (identity.BuildMetadata{}) {
		g.Metadata = &gen.BuildMetadata{
			Commit: optString(m.Commit), Branch: optString(m.Branch), PipelineUrl: optString(m.PipelineURL),
			StartedAt: m.StartedAt, FinishedAt: m.FinishedAt,
		}
	}
	return g
}

func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// buildDetail is a build with its components, reconciled against what it
// declared (FR-3.5).
func buildDetail(b identity.Build, u ledger.BuildUsage) gen.GetBuild200JSONResponse {
	sum := build(b, u)
	out := gen.GetBuild200JSONResponse{
		Id: sum.Id, Name: sum.Name, Identity: sum.Identity, Project: sum.Project, Versions: sum.Versions,
		FirstAt: sum.FirstAt, LastAt: sum.LastAt, Metadata: sum.Metadata,
		Components: []gen.Component{}, DeclaredOnly: &[]gen.Component{}, DeclaredFiles: &[]gen.DeclaredFile{},
	}
	reconciled := len(u.Declared) > 0
	for _, c := range u.Components {
		g := gen.Component{Purl: c.Package, Version: c.Version}
		if reconciled {
			g.Declared = &c.Declared
		}
		if len(c.Scopes) > 0 {
			g.Scopes = &c.Scopes
		}
		if c.Observed {
			out.Components = append(out.Components, g)
		} else {
			*out.DeclaredOnly = append(*out.DeclaredOnly, g)
		}
	}
	for _, f := range u.Declared {
		*out.DeclaredFiles = append(*out.DeclaredFiles, gen.DeclaredFile{
			File: f.File, Sha256: f.SHA256, Ecosystem: f.Ecosystem, Bytes: f.Bytes,
			Parts: f.Parts, PartsReceived: f.PartsReceived, DeclaredAt: f.DeclaredAt,
		})
	}
	return out
}

func timePtr(t time.Time) *time.Time { return &t }
