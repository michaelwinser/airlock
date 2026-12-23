// Package store implements identity.Service on PostgreSQL, in the
// identity schema (migrations 0002, 0003).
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

// now is the clock's time as PostgreSQL stores it (microseconds).
func (s *Store) now() time.Time { return s.clk.Now().UTC().Truncate(time.Microsecond) }

// newID returns a new ULID and its uuid form.
func (s *Store) newID() (string, pgtype.UUID, error) {
	u := s.ids.New()
	uid, err := postgres.UUID(u)
	if err != nil {
		return "", pgtype.UUID{}, fmt.Errorf("new id: %w", err)
	}
	return u, uid, nil
}

// CreateProject implements identity.Service.
func (s *Store) CreateProject(ctx context.Context, actor, path string) (identity.Project, error) {
	if err := checkPath(path); err != nil {
		return identity.Project{}, err
	}
	newID, uid, err := s.newID()
	if err != nil {
		return identity.Project{}, err
	}
	now := s.now()
	var p identity.Project
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		row, err := query.New(tx).RegisterProject(ctx, query.RegisterProjectParams{ID: uid, Path: path, CreatedAt: ts(now)})
		if errors.Is(err, pgx.ErrNoRows) { // Already registered.
			return fmt.Errorf("project %q is %w", path, identity.ErrExists)
		}
		if err != nil {
			return fmt.Errorf("register project: %w", err)
		}
		p = project(row.ID, row.Path, row.CreatedAt, row.RegisteredAt)
		action := "project.create"
		if p.ID != newID {
			action = "project.register" // It was observed in builds first.
		}
		return audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: now, Actor: actor,
			Action: action, Target: "project:" + path, After: p,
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
		return fmt.Errorf("%w project path: it cannot contain %q, which separates the build", identity.ErrInvalid, shared.Separator)
	}
	if _, err := shared.Parse(path); err != nil {
		return fmt.Errorf("%w project path: %s", identity.ErrInvalid, strings.TrimPrefix(err.Error(), shared.ErrInvalid.Error()+": "))
	}
	return nil
}

// ProjectByID implements identity.Service.
func (s *Store) ProjectByID(ctx context.Context, projectID string) (identity.Project, error) {
	uid, err := postgres.UUID(projectID)
	if err != nil {
		return identity.Project{}, errNoProject
	}
	row, err := query.New(s.pool).ProjectByID(ctx, uid)
	if err != nil {
		return identity.Project{}, readErr(err, errNoProject, "read project")
	}
	return project(row.ID, row.Path, row.CreatedAt, row.RegisteredAt), nil
}

// ProjectByPath implements identity.Service.
func (s *Store) ProjectByPath(ctx context.Context, path string) (identity.Project, error) {
	row, err := query.New(s.pool).ProjectByPath(ctx, path)
	if err != nil {
		return identity.Project{}, readErr(err, errNoProject, "read project")
	}
	return project(row.ID, row.Path, row.CreatedAt, row.RegisteredAt), nil
}

// Projects implements identity.Service.
func (s *Store) Projects(ctx context.Context, after string, limit int) ([]identity.Project, error) {
	rows, err := query.New(s.pool).ListProjects(ctx, query.ListProjectsParams{After: after, MaxRows: pageSize(limit)})
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	out := make([]identity.Project, len(rows))
	for i, r := range rows {
		out[i] = project(r.ID, r.Path, r.CreatedAt, r.RegisteredAt)
	}
	return out, nil
}

var errNoProject = fmt.Errorf("project %w", identity.ErrNotFound)

func project(uid pgtype.UUID, path string, created, registered pgtype.Timestamptz) identity.Project {
	return identity.Project{ID: postgres.ULID(uid), Path: path, CreatedAt: created.Time.UTC(), RegisteredAt: tsPtr(registered)}
}

// readErr maps no rows to notFound and wraps anything else.
func readErr(err, notFound error, what string) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return notFound
	}
	return fmt.Errorf("%s: %w", what, err)
}

func pageSize(limit int) int32 {
	if limit <= 0 || limit > identity.MaxPage {
		return identity.MaxPage
	}
	return int32(limit)
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

func tsPtr(t pgtype.Timestamptz) *time.Time {
	if !t.Valid {
		return nil
	}
	u := t.Time.UTC()
	return &u
}
