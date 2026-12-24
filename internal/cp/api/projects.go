package api

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
)

// ID prefixes shown in the API (ARCH-DATA-6).
const projectPrefix = "prj_"

// defaultLimit is a page's size when the caller gives none.
const defaultLimit = 100

// CreateProject implements gen.StrictServerInterface.
func (s *server) CreateProject(ctx context.Context, req gen.CreateProjectRequestObject) (gen.CreateProjectResponseObject, error) {
	p, err := s.identity.CreateProject(ctx, actor(ctx), req.Body.Path)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.CreateProject201JSONResponse(project(p)), nil
}

// GetProject implements gen.StrictServerInterface.
func (s *server) GetProject(ctx context.Context, req gen.GetProjectRequestObject) (gen.GetProjectResponseObject, error) {
	var (
		p   identity.Project
		err error
	)
	if rest, ok := strings.CutPrefix(req.Project, projectPrefix); ok {
		p, err = s.identity.ProjectByID(ctx, rest)
	} else {
		p, err = s.identity.ProjectByPath(ctx, req.Project)
	}
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.GetProject200JSONResponse(project(p)), nil
}

// ListProjects implements gen.StrictServerInterface.
func (s *server) ListProjects(ctx context.Context, req gen.ListProjectsRequestObject) (gen.ListProjectsResponseObject, error) {
	items, next, err := page(ctx, req.Params.Cursor, req.Params.Limit, s.identity.Projects,
		func(p identity.Project) string { return p.Path }, project)
	if err != nil {
		return nil, err
	}
	return gen.ListProjects200JSONResponse{Items: items, NextCursor: next}, nil
}

// page runs a keyset list (ARCH-API-8): it asks for one row more than the
// limit to learn whether there is a next page, whose cursor is the last
// shown row's key.
func page[T, Out any](ctx context.Context, cursor *string, limitParam *int,
	list func(ctx context.Context, after string, limit int) ([]T, error),
	key func(T) string, conv func(T) Out,
) ([]Out, *string, error) {
	after, err := decodeCursor(cursor)
	if err != nil {
		return nil, nil, err
	}
	limit := defaultLimit
	if limitParam != nil {
		limit = *limitParam
	}
	if limit < 1 || limit > identity.MaxPage {
		return nil, nil, &badRequest{errors.New("limit must be between 1 and 500")}
	}
	rows, err := list(ctx, after, limit+1)
	if err != nil {
		return nil, nil, err
	}
	out := make([]Out, 0, min(len(rows), limit))
	var next *string
	for i, r := range rows {
		if i == limit {
			c := encodeCursor(key(rows[i-1]))
			next = &c
			break
		}
		out = append(out, conv(r))
	}
	return out, next, nil
}

func project(p identity.Project) gen.Project {
	return gen.Project{Id: projectPrefix + p.ID, Path: p.Path, CreatedAt: p.CreatedAt, RegisteredAt: p.RegisteredAt}
}

// Cursors are opaque to clients: the last key of the previous page.
func encodeCursor(key string) string { return base64.RawURLEncoding.EncodeToString([]byte(key)) }

func decodeCursor(c *string) (string, error) {
	if c == nil || *c == "" {
		return "", nil
	}
	b, err := base64.RawURLEncoding.DecodeString(*c)
	if err != nil {
		return "", &badRequest{errors.New("cursor is not one this API returned")}
	}
	return string(b), nil
}
