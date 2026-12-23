package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/michaelwinser/airlock/internal/cp/audit"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

// Store implements identity.Service.
type Store struct {
	pool *pgxpool.Pool
	clk  clock.Clock
	ids  id.Generator
}

var _ identity.Service = (*Store)(nil)

// New returns a Store on pool.
func New(pool *pgxpool.Pool, clk clock.Clock, ids id.Generator) *Store {
	return &Store{pool: pool, clk: clk, ids: ids}
}

// CreateProject implements identity.Service.
func (s *Store) CreateProject(ctx context.Context, actor, path string) (identity.Project, error) {
	if err := checkPath(path); err != nil {
		return identity.Project{}, err
	}
	p := identity.Project{ID: s.ids.New(), Path: path, CreatedAt: s.clk.Now().UTC().Truncate(time.Microsecond)} // PostgreSQL keeps microseconds.
	uid, err := postgres.UUID(p.ID)
	if err != nil {
		return identity.Project{}, err //nolint:wrapcheck // Already says what is wrong.
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		_, err := query.New(tx).InsertProject(ctx, query.InsertProjectParams{ID: uid, Path: path, CreatedAt: ts(p.CreatedAt)})
		if errors.Is(err, pgx.ErrNoRows) { // ON CONFLICT DO NOTHING: the path is taken.
			return fmt.Errorf("project %q is %w", path, identity.ErrExists)
		}
		if err != nil {
			return fmt.Errorf("insert project: %w", err)
		}
		return audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: p.CreatedAt, Actor: actor,
			Action: "project.create", Target: "project:" + path, After: p,
		})
	})
	if err != nil {
		return identity.Project{}, err //nolint:wrapcheck // Sentinels pass through; others are wrapped above.
	}
	return p, nil
}

// checkPath applies the asserted-identity grammar to a project path.
func checkPath(path string) error {
	if strings.Contains(path, shared.Separator) {
		return fmt.Errorf("%w: a project path cannot contain %q, which separates the build", identity.ErrInvalid, shared.Separator)
	}
	if _, err := shared.Parse(path); err != nil {
		return fmt.Errorf("%w: %s", identity.ErrInvalid, strings.TrimPrefix(err.Error(), shared.ErrInvalid.Error()+": "))
	}
	return nil
}

// ProjectByID implements identity.Service.
func (s *Store) ProjectByID(ctx context.Context, projectID string) (identity.Project, error) {
	uid, err := postgres.UUID(projectID)
	if err != nil {
		return identity.Project{}, identity.ErrNotFound
	}
	row, err := query.New(s.pool).ProjectByID(ctx, uid)
	return project(row.ID, row.Path, row.CreatedAt, err)
}

// ProjectByPath implements identity.Service.
func (s *Store) ProjectByPath(ctx context.Context, path string) (identity.Project, error) {
	row, err := query.New(s.pool).ProjectByPath(ctx, path)
	return project(row.ID, row.Path, row.CreatedAt, err)
}

// Projects implements identity.Service.
func (s *Store) Projects(ctx context.Context, after string, limit int) ([]identity.Project, error) {
	if limit <= 0 || limit > identity.MaxPage {
		limit = identity.MaxPage
	}
	rows, err := query.New(s.pool).ListProjects(ctx, query.ListProjectsParams{After: after, MaxRows: int32(limit)})
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	out := make([]identity.Project, len(rows))
	for i, r := range rows {
		out[i] = identity.Project{ID: postgres.ULID(r.ID), Path: r.Path, CreatedAt: r.CreatedAt.Time.UTC()}
	}
	return out, nil
}

func project(id pgtype.UUID, path string, created pgtype.Timestamptz, err error) (identity.Project, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.Project{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.Project{}, fmt.Errorf("read project: %w", err)
	}
	return identity.Project{ID: postgres.ULID(id), Path: path, CreatedAt: created.Time.UTC()}, nil
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
