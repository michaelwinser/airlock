package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

var errNoBuild = fmt.Errorf("build %w", identity.ErrNotFound)

// uuids converts ULIDs, skipping malformed ones: they name nothing.
func uuids(ids []string) []pgtype.UUID {
	out := make([]pgtype.UUID, 0, len(ids))
	for _, id := range ids {
		if u, err := postgres.UUID(id); err == nil {
			out = append(out, u)
		}
	}
	return out
}

// ProjectsByIDs implements identity.Service.
func (s *Store) ProjectsByIDs(ctx context.Context, ids []string) (map[string]identity.Project, error) {
	rows, err := query.New(s.pool).ProjectsByIDs(ctx, uuids(ids))
	if err != nil {
		return nil, fmt.Errorf("read projects: %w", err)
	}
	out := make(map[string]identity.Project, len(rows))
	for _, r := range rows {
		p := project(r.ID, r.Path, r.CreatedAt, r.RegisteredAt)
		out[p.ID] = p
	}
	return out, nil
}

// BuildsByIDs implements identity.Service.
func (s *Store) BuildsByIDs(ctx context.Context, ids []string) (map[string]identity.Build, error) {
	rows, err := query.New(s.pool).BuildsByIDs(ctx, uuids(ids))
	if err != nil {
		return nil, fmt.Errorf("read builds: %w", err)
	}
	out := make(map[string]identity.Build, len(rows))
	for _, r := range rows {
		b := build(r.ID, r.ProjectID, r.Path, r.ExternalID, r.CreatedAt)
		out[b.ID] = b
	}
	return out, nil
}

// BuildByName implements identity.Service.
func (s *Store) BuildByName(ctx context.Context, id shared.Identity) (identity.Build, error) {
	r, err := query.New(s.pool).BuildByName(ctx, query.BuildByNameParams{Path: id.Project, ExternalID: id.Build})
	if err != nil {
		return identity.Build{}, readErr(err, errNoBuild, "read build")
	}
	return build(r.ID, r.ProjectID, r.Path, r.ExternalID, r.CreatedAt), nil
}

func build(id, projectID pgtype.UUID, path, name string, created pgtype.Timestamptz) identity.Build {
	return identity.Build{
		ID: postgres.ULID(id), ProjectID: postgres.ULID(projectID), Project: path, Name: name, CreatedAt: created.Time.UTC(),
	}
}
