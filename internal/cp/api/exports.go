package api

import (
	"context"
	"errors"
	"fmt"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/reports"
)

var (
	errNoExports = errors.New("exports are not available: the control plane has no storage (set storage.url)")
	errNoExport  = fmt.Errorf("export %w", reports.ErrNotFound)
)

// ListExports implements gen.StrictServerInterface.
func (s *server) ListExports(ctx context.Context, _ gen.ListExportsRequestObject) (gen.ListExportsResponseObject, error) {
	if s.exports == nil {
		return nil, &badRequest{errNoExports}
	}
	list, err := s.exports.Exports(ctx, 100)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	out := gen.ListExports200JSONResponse{Items: make([]gen.Export, len(list))}
	for i, e := range list {
		out.Items[i] = exportOut(e, nil)
	}
	return out, nil
}

// CreateExport implements gen.StrictServerInterface.
func (s *server) CreateExport(ctx context.Context, req gen.CreateExportRequestObject) (gen.CreateExportResponseObject, error) {
	if s.exports == nil {
		return nil, &badRequest{errNoExports}
	}
	b := req.Body
	r := reports.ExportRequest{Dataset: string(b.Dataset), Project: opt0(b.Project), By: actor(ctx)}
	if b.Format != nil {
		r.Format = string(*b.Format)
	}
	if b.Since != nil {
		r.Since = *b.Since
	}
	if b.Until != nil {
		r.Until = *b.Until
	}
	e, err := s.exports.CreateExport(ctx, r)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.CreateExport202JSONResponse(exportOut(e, nil)), nil
}

// GetExport implements gen.StrictServerInterface.
func (s *server) GetExport(ctx context.Context, req gen.GetExportRequestObject) (gen.GetExportResponseObject, error) {
	if s.exports == nil {
		return nil, &badRequest{errNoExports}
	}
	e, ok, err := s.exports.Export(ctx, req.Id)
	switch {
	case err != nil:
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	case !ok:
		return nil, errNoExport
	}
	links, err := s.exports.Links(ctx, e)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.GetExport200JSONResponse(exportOut(e, links)), nil
}

// exportOut renders an export; its files appear only with links.
func exportOut(e reports.Export, links []reports.Link) gen.Export {
	out := gen.Export{
		Id: e.ID, Dataset: e.Dataset, Format: gen.ExportFormat(e.Format), State: gen.ExportState(e.State),
		CreatedAt: e.CreatedAt, By: e.By, Project: optString(e.Project), Error: optString(e.Error),
		Since: optionalTime(e.Since), Until: optionalTime(e.Until), FinishedAt: optionalTime(e.FinishedAt),
		Files: make([]gen.ExportFile, len(links)),
	}
	for i, l := range links {
		out.Files[i] = gen.ExportFile{Name: l.Name, Rows: l.Rows, Bytes: l.Bytes, Sha256: l.SHA256, Url: l.URL, ExpiresAt: l.Expires}
	}
	return out
}
