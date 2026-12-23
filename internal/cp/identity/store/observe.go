package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

// maxObserve caps one Observe call, which is one batch of events.
const maxObserve = 1000

// Observe implements identity.Service. Projects and builds it creates are
// not audited: they record what clients asserted, not an operator's change.
func (s *Store) Observe(ctx context.Context, ids []shared.Identity) (map[shared.Identity]identity.Observed, error) {
	if len(ids) > maxObserve {
		return nil, fmt.Errorf("%w: observe %d identities at once, more than %d", identity.ErrInvalid, len(ids), maxObserve)
	}
	out := make(map[shared.Identity]identity.Observed, len(ids))
	projects := map[string]pgtype.UUID{}
	q := query.New(s.pool)
	for _, i := range ids {
		if _, done := out[i]; done {
			continue
		}
		if err := checkIdentity(i); err != nil {
			return nil, err
		}
		pid, ok := projects[i.Project]
		if !ok {
			var err error
			if pid, err = s.observe(func(uid pgtype.UUID) (pgtype.UUID, error) {
				return q.ObserveProject(ctx, query.ObserveProjectParams{ID: uid, Path: i.Project, CreatedAt: ts(s.now())})
			}); err != nil {
				return nil, fmt.Errorf("observe project %q: %w", i.Project, err)
			}
			projects[i.Project] = pid
		}
		o := identity.Observed{ProjectID: postgres.ULID(pid)}
		if i.Build != "" {
			bid, err := s.observe(func(uid pgtype.UUID) (pgtype.UUID, error) {
				return q.ObserveBuild(ctx, query.ObserveBuildParams{ID: uid, ProjectID: pid, ExternalID: i.Build, CreatedAt: ts(s.now())})
			})
			if err != nil {
				return nil, fmt.Errorf("observe build %q: %w", i, err)
			}
			o.BuildID = postgres.ULID(bid)
		}
		out[i] = o
	}
	return out, nil
}

// observe runs an insert-or-select once more if it returned no row: that
// happens when a concurrent transaction inserted the same key after this
// statement's snapshot, and the retry's snapshot sees it.
func (s *Store) observe(run func(pgtype.UUID) (pgtype.UUID, error)) (pgtype.UUID, error) {
	for attempt := 0; ; attempt++ {
		_, uid, err := s.newID()
		if err != nil {
			return pgtype.UUID{}, err
		}
		got, err := run(uid)
		if errors.Is(err, pgx.ErrNoRows) && attempt == 0 {
			continue
		}
		return got, err
	}
}

func checkIdentity(i shared.Identity) error {
	parsed, err := shared.Parse(i.String())
	if err != nil || parsed != i {
		return fmt.Errorf("%w identity %q", identity.ErrInvalid, i)
	}
	return nil
}
