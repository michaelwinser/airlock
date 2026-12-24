package api

import (
	"context"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
)

const (
	edgePrefix  = "edg_"
	tokenPrefix = "tok_"
)

// CreateEdge implements gen.StrictServerInterface.
func (s *server) CreateEdge(ctx context.Context, req gen.CreateEdgeRequestObject) (gen.CreateEdgeResponseObject, error) {
	e, err := s.identity.CreateEdge(ctx, actor(ctx), req.Body.Name)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.CreateEdge201JSONResponse(edge(e)), nil
}

// ListEdges implements gen.StrictServerInterface.
func (s *server) ListEdges(ctx context.Context, req gen.ListEdgesRequestObject) (gen.ListEdgesResponseObject, error) {
	items, next, err := page(ctx, req.Params.Cursor, req.Params.Limit, s.identity.Edges,
		func(e identity.Edge) string { return e.Name }, edge)
	if err != nil {
		return nil, err
	}
	return gen.ListEdges200JSONResponse{Items: items, NextCursor: next}, nil
}

// IssueEdgeToken implements gen.StrictServerInterface.
func (s *server) IssueEdgeToken(ctx context.Context, req gen.IssueEdgeTokenRequestObject) (gen.IssueEdgeTokenResponseObject, error) {
	t, err := s.identity.IssueEdgeToken(ctx, actor(ctx), req.Edge)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.IssueEdgeToken201JSONResponse{
		Id: tokenPrefix + t.ID, Edge: req.Edge, Token: t.Secret.Reveal(), CreatedAt: t.CreatedAt,
	}, nil
}

func edge(e identity.Edge) gen.Edge {
	return gen.Edge{Id: edgePrefix + e.ID, Name: e.Name, CreatedAt: e.CreatedAt, LastUsedAt: e.LastUsedAt}
}
