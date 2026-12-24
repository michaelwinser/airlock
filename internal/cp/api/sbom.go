package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/sbom"
)

var errNoSBOM = errors.New("SBOMs are not available on this control plane")

// GetBuildSbom implements gen.StrictServerInterface.
func (s *server) GetBuildSbom(ctx context.Context, req gen.GetBuildSbomRequestObject) (gen.GetBuildSbomResponseObject, error) {
	if s.sbom == nil {
		return nil, errNoSBOM
	}
	b, err := s.build(ctx, req.Build)
	if err != nil {
		return nil, err
	}
	format := sbom.FormatCycloneDX
	if req.Params.Format != nil {
		format = string(*req.Params.Format)
	}
	doc, err := s.sbom.Build(ctx, sbom.Subject{ID: buildPrefix + b.ID, Name: b.Project, Version: b.Name, LedgerID: b.ID}, format)
	if err != nil {
		return nil, sbomError(err)
	}
	return sbomResponse(doc), nil
}

// GetProjectSbom implements gen.StrictServerInterface.
func (s *server) GetProjectSbom(ctx context.Context, req gen.GetProjectSbomRequestObject) (gen.GetProjectSbomResponseObject, error) {
	if s.sbom == nil {
		return nil, errNoSBOM
	}
	p, err := s.project(ctx, req.Project)
	if err != nil {
		return nil, err
	}
	format := sbom.FormatCycloneDX
	if req.Params.Format != nil {
		format = string(*req.Params.Format)
	}
	if req.Params.Branch != nil {
		return s.branchSBOM(ctx, p, *req.Params.Branch, req.Params.Since != nil || req.Params.Until != nil, format)
	}
	var w sbom.Window
	if req.Params.Since != nil {
		w.Since = req.Params.Since.Time
	}
	if req.Params.Until != nil {
		w.Until = req.Params.Until.Time
	}
	doc, err := s.sbom.Project(ctx, sbom.Subject{ID: projectPrefix + p.ID, Name: p.Path, LedgerID: p.ID}, w, format)
	if err != nil {
		return nil, sbomError(err)
	}
	return sbomResponse(doc), nil
}

// branchSBOM is the SBOM of the project's newest build on branch.
func (s *server) branchSBOM(ctx context.Context, p identity.Project, branch string, window bool, format string) (gen.GetProjectSbomResponseObject, error) {
	if window {
		return nil, &badRequest{errors.New("branch names one build: drop since and until")}
	}
	b, err := s.identity.LatestBuild(ctx, p.ID, branch)
	if errors.Is(err, identity.ErrNotFound) {
		return nil, fmt.Errorf("no build of %s on branch %q has reported itself (airlockctl ci begin --branch): %w", p.Path, branch, identity.ErrNotFound)
	}
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	doc, err := s.sbom.Build(ctx, sbom.Subject{ID: buildPrefix + b.ID, Name: b.Project, Version: b.Name, LedgerID: b.ID}, format)
	if err != nil {
		return nil, sbomError(err)
	}
	return sbomResponse(doc), nil
}

func sbomError(err error) error {
	if errors.Is(err, sbom.ErrFormat) || errors.Is(err, sbom.ErrWindow) {
		return &badRequest{err}
	}
	return err
}

// sbomResponse writes an encoded SBOM as it is.
type sbomResponse sbom.Document

func (r sbomResponse) write(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", r.ContentType)
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(r.Body)
	return err //nolint:wrapcheck // The client went away; nothing to add.
}

func (r sbomResponse) VisitGetBuildSbomResponse(w http.ResponseWriter) error   { return r.write(w) }
func (r sbomResponse) VisitGetProjectSbomResponse(w http.ResponseWriter) error { return r.write(w) }
