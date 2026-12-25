package api

import (
	"context"
	"errors"
	"fmt"
	"strings"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

var errNoVEX = fmt.Errorf("VEX statement %w", vuln.ErrNotFound)

// ListVEX implements gen.StrictServerInterface.
func (s *server) ListVEX(ctx context.Context, req gen.ListVEXRequestObject) (gen.ListVEXResponseObject, error) {
	if s.vex == nil {
		return nil, &badRequest{errNoVuln}
	}
	pkg := ""
	if req.Params.Package != nil {
		p, err := waivable(*req.Params.Package)
		if err != nil {
			return nil, err
		}
		pkg = p
	}
	out, err := s.vex.VEXStatements(ctx, req.Params.All != nil && *req.Params.All, pkg)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	list := gen.ListVEX200JSONResponse{Items: make([]gen.VEXStatement, len(out))}
	for i, v := range out {
		list.Items[i] = vexOut(v)
	}
	return list, nil
}

// AddVEX implements gen.StrictServerInterface.
func (s *server) AddVEX(ctx context.Context, req gen.AddVEXRequestObject) (gen.AddVEXResponseObject, error) {
	if s.vex == nil {
		return nil, &badRequest{errNoVuln}
	}
	b := req.Body
	purl, err := waivable(b.Purl)
	if err != nil {
		return nil, err
	}
	by, err := attributed(ctx, b.By)
	if err != nil {
		return nil, err
	}
	st := vuln.VEX{Advisory: b.Advisory, Status: string(b.Status), Justification: opt0(b.Justification), Detail: opt0(b.Detail), Author: by}
	pkg, version, _ := cutVersion(purl)
	st.Package, st.Versions = pkg, version
	if b.Versions != nil && *b.Versions != "" {
		if version != "" {
			return nil, &badRequest{errors.New("give a versioned purl or versions, not both")}
		}
		st.Versions = *b.Versions
	}
	out, err := s.vex.AddVEX(ctx, actor(ctx), st)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.AddVEX201JSONResponse(vexOut(out)), nil
}

// GetVEX implements gen.StrictServerInterface.
func (s *server) GetVEX(ctx context.Context, req gen.GetVEXRequestObject) (gen.GetVEXResponseObject, error) {
	if s.vex == nil {
		return nil, &badRequest{errNoVuln}
	}
	v, ok, err := s.vex.VEXStatement(ctx, req.Id)
	switch {
	case err != nil:
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	case !ok:
		return nil, errNoVEX
	}
	return gen.GetVEX200JSONResponse(vexOut(v)), nil
}

// RevokeVEX implements gen.StrictServerInterface.
func (s *server) RevokeVEX(ctx context.Context, req gen.RevokeVEXRequestObject) (gen.RevokeVEXResponseObject, error) {
	if s.vex == nil {
		return nil, &badRequest{errNoVuln}
	}
	by, err := attributed(ctx, req.Body.By)
	if err != nil {
		return nil, err
	}
	v, err := s.vex.RevokeVEX(ctx, actor(ctx), req.Id, by)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.RevokeVEX200JSONResponse(vexOut(v)), nil
}

func vexOut(v vuln.VEX) gen.VEXStatement {
	out := gen.VEXStatement{
		Id: v.ID, Advisory: v.Advisory, Purl: v.Package, Versions: v.Versions, Status: gen.VEXStatementStatus(v.Status),
		Justification: v.Justification, Detail: v.Detail, Author: v.Author, Source: v.Source, CreatedAt: v.CreatedAt,
		State: gen.VEXStatementStateActive, RevokedBy: opt(v.RevokedBy),
	}
	if !v.RevokedAt.IsZero() {
		out.State, out.RevokedAt = gen.VEXStatementStateRevoked, &v.RevokedAt
	}
	return out
}

func findingVEX(v *vuln.VEX) *gen.FindingVEX {
	if v == nil {
		return nil
	}
	return &gen.FindingVEX{Id: v.ID, Status: gen.FindingVEXStatus(v.Status), Justification: v.Justification, Detail: v.Detail, Author: v.Author}
}

func opt0(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// cutVersion splits a package URL waivable spelled into the versionless
// URL and the version, if it has one (npm scopes are spelled %40, so @
// only starts a version).
func cutVersion(purl string) (pkg, version string, ok bool) {
	i := strings.LastIndex(purl, "@")
	if i < 0 {
		return purl, "", false
	}
	return purl[:i], purl[i+1:], true
}

var errNoDTrack = errors.New("Dependency-Track is not configured on this control plane: set dtrack.url and dtrack.api_key (docs/configuration.md)")

// SyncDTrack implements gen.StrictServerInterface.
func (s *server) SyncDTrack(ctx context.Context, _ gen.SyncDTrackRequestObject) (gen.SyncDTrackResponseObject, error) {
	if s.dtrack == nil {
		return nil, &badRequest{errNoDTrack}
	}
	if err := s.dtrack.Sync(ctx); err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.SyncDTrack202Response{}, nil
}
