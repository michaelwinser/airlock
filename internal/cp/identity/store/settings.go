package store

import (
	"context"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/audit"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/store/query"
)

// Settings implements identity.Service.
func (s *Store) Settings(ctx context.Context) (identity.Settings, error) {
	row, err := query.New(s.pool).Settings(ctx)
	if err != nil {
		return identity.Settings{}, fmt.Errorf("read settings: %w", err)
	}
	return settings(row.RequireRegisteredProject, row.SettingsUpdatedAt), nil
}

// UpdateSettings implements identity.Service. An update that changes
// nothing is not written or audited.
func (s *Store) UpdateSettings(ctx context.Context, actor string, u identity.SettingsUpdate) (identity.Settings, error) {
	now := s.now()
	var out identity.Settings
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		row, err := q.LockSettings(ctx)
		if err != nil {
			return fmt.Errorf("read settings: %w", err)
		}
		before := settings(row.RequireRegisteredProject, row.SettingsUpdatedAt)
		after := before
		if u.RequireRegisteredProject != nil {
			after.RequireRegisteredProject = *u.RequireRegisteredProject
		}
		if after == before {
			out = before
			return nil
		}
		after.UpdatedAt = &now
		if err := q.UpdateSettings(ctx, query.UpdateSettingsParams{
			RequireRegisteredProject: after.RequireRegisteredProject, SettingsUpdatedAt: ts(now),
		}); err != nil {
			return fmt.Errorf("update settings: %w", err)
		}
		out = after
		return audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: now, Actor: actor, Action: "settings.update", Target: "org:default",
			Before: before, After: after,
		})
	})
	if err != nil {
		return identity.Settings{}, err //nolint:wrapcheck // Wrapped above.
	}
	return out, nil
}

func settings(require bool, updated pgtype.Timestamptz) identity.Settings {
	out := identity.Settings{RequireRegisteredProject: require}
	if updated.Valid {
		t := updated.Time.UTC()
		out.UpdatedAt = &t
	}
	return out
}

// RegisteredPaths implements identity.Service. It sorts in Go: byte order
// is what edges search, whatever the database's collation.
func (s *Store) RegisteredPaths(ctx context.Context) ([]string, error) {
	paths, err := query.New(s.pool).RegisteredPaths(ctx)
	if err != nil {
		return nil, fmt.Errorf("read registered projects: %w", err)
	}
	slices.Sort(paths)
	return paths, nil
}
