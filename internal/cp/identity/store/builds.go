package store

import (
	"context"
	"fmt"
	"time"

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
	return out, s.withMetadata(ctx, out)
}

// BuildByName implements identity.Service.
func (s *Store) BuildByName(ctx context.Context, id shared.Identity) (identity.Build, error) {
	r, err := query.New(s.pool).BuildByName(ctx, query.BuildByNameParams{Path: id.Project, ExternalID: id.Build})
	if err != nil {
		return identity.Build{}, readErr(err, errNoBuild, "read build")
	}
	return s.oneWithMetadata(ctx, build(r.ID, r.ProjectID, r.Path, r.ExternalID, r.CreatedAt))
}

// LatestBuild implements identity.Service.
func (s *Store) LatestBuild(ctx context.Context, projectID, branch string) (identity.Build, error) {
	pid, err := postgres.UUID(projectID)
	if err != nil {
		return identity.Build{}, errNoBuild
	}
	r, err := query.New(s.pool).LatestBuild(ctx, query.LatestBuildParams{ProjectID: pid, Branch: branch})
	if err != nil {
		return identity.Build{}, readErr(err, errNoBuild, "read latest build")
	}
	return s.oneWithMetadata(ctx, build(r.ID, r.ProjectID, r.Path, r.ExternalID, r.CreatedAt))
}

// SetBuildMetadata implements identity.Service. Like Observe, it is not
// audited: it records what a CI job said, not an operator's change.
func (s *Store) SetBuildMetadata(ctx context.Context, id shared.Identity, m identity.BuildMetadata, at time.Time) error {
	if id.Build == "" {
		return fmt.Errorf("%w: %s names no build", identity.ErrInvalid, id)
	}
	obs, err := s.Observe(ctx, []shared.Identity{id})
	if err != nil {
		return err
	}
	bid, err := postgres.UUID(obs[id].BuildID)
	if err != nil {
		return fmt.Errorf("observed build: %w", err)
	}
	q := query.New(s.pool)
	for field, value := range metadataFields(m) {
		if err := q.SetBuildMetadata(ctx, query.SetBuildMetadataParams{BuildID: bid, Field: field, Value: value, At: ts(at)}); err != nil {
			return fmt.Errorf("set build %s: %w", field, err)
		}
	}
	return nil
}

func metadataFields(m identity.BuildMetadata) map[string]string {
	out := map[string]string{}
	for field, v := range map[string]string{
		identity.FieldCommit: m.Commit, identity.FieldBranch: m.Branch, identity.FieldPipelineURL: m.PipelineURL,
	} {
		if v != "" {
			out[field] = v
		}
	}
	for field, t := range map[string]*time.Time{identity.FieldStartedAt: m.StartedAt, identity.FieldFinishedAt: m.FinishedAt} {
		if t != nil {
			out[field] = t.UTC().Format(time.RFC3339Nano)
		}
	}
	return out
}

func (s *Store) oneWithMetadata(ctx context.Context, b identity.Build) (identity.Build, error) {
	m := map[string]identity.Build{b.ID: b}
	if err := s.withMetadata(ctx, m); err != nil {
		return identity.Build{}, err
	}
	return m[b.ID], nil
}

// withMetadata fills the builds' metadata.
func (s *Store) withMetadata(ctx context.Context, builds map[string]identity.Build) error {
	if len(builds) == 0 {
		return nil
	}
	ids := make([]string, 0, len(builds))
	for id := range builds {
		ids = append(ids, id)
	}
	rows, err := query.New(s.pool).BuildMetadata(ctx, uuids(ids))
	if err != nil {
		return fmt.Errorf("read build metadata: %w", err)
	}
	for _, r := range rows {
		id := postgres.ULID(r.BuildID)
		b := builds[id]
		setField(&b.Metadata, r.Field, r.Value)
		builds[id] = b
	}
	return nil
}

func setField(m *identity.BuildMetadata, field, value string) {
	switch field {
	case identity.FieldCommit:
		m.Commit = value
	case identity.FieldBranch:
		m.Branch = value
	case identity.FieldPipelineURL:
		m.PipelineURL = value
	case identity.FieldStartedAt, identity.FieldFinishedAt:
		t, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			return // Not written by this store.
		}
		if field == identity.FieldStartedAt {
			m.StartedAt = &t
		} else {
			m.FinishedAt = &t
		}
	}
}

func build(id, projectID pgtype.UUID, path, name string, created pgtype.Timestamptz) identity.Build {
	return identity.Build{
		ID: postgres.ULID(id), ProjectID: postgres.ULID(projectID), Project: path, Name: name, CreatedAt: created.Time.UTC(),
	}
}
