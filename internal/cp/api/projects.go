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
	after, err := decodeCursor(req.Params.Cursor)
	if err != nil {
		return nil, err
	}
	limit := defaultLimit
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	if limit < 1 || limit > identity.MaxPage {
		return nil, &badRequest{errors.New("limit must be between 1 and 500")}
	}
	// One extra row says whether there is a next page.
	ps, err := s.identity.Projects(ctx, after, limit+1)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	out := gen.ListProjects200JSONResponse{Items: make([]gen.Project, 0, min(len(ps), limit))}
	for i, p := range ps {
		if i == limit {
			next := encodeCursor(ps[i-1].Path)
			out.NextCursor = &next
			break
		}
		out.Items = append(out.Items, project(p))
	}
	return out, nil
}

func project(p identity.Project) gen.Project {
	return gen.Project{Id: projectPrefix + p.ID, Path: p.Path, CreatedAt: p.CreatedAt}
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
