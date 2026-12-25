// Package jobs is the control plane's durable background work (DESIGN
// §4.3, ARCH-ASYNC-1..3): a PostgreSQL-backed queue in the jobs schema
// (migration 0009), workers that claim jobs with SELECT ... FOR UPDATE
// SKIP LOCKED, and periodic schedules run by one replica at a time.
//
// Delivery is at least once. A worker that dies mid-job loses its lease
// and another claims the job again, so every handler must be idempotent.
// A worker that shuts down mid-job releases its claim, so the job runs
// again at once rather than after the lease.
// A job kind declares its timeout, attempts and backoff; a job out of
// attempts is kept as dead and counted in `airlockctl status`.
//
// Other modules enqueue with Queue.Enqueue, passing their own
// transaction, so the work and the change that causes it commit together.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/jobs/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

// DB is a pool or a transaction.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

var _ query.DBTX = DB(nil)

// Job is one claimed unit of work.
type Job struct {
	ID      string
	Kind    string
	Key     string // empty if the job has no idempotency key
	Payload json.RawMessage
	Attempt int // 1 on the first run
}

// Spec is a job to enqueue.
type Spec struct {
	Kind string
	// Key, if set, makes the job idempotent: while a job of this kind and
	// key is queued, enqueueing again only refreshes its payload, and if
	// it is running it runs once more when it finishes.
	Key     string
	Payload any       // encoded as JSON; nil means {}
	At      time.Time // not before; zero means now
}

// Enqueuer adds jobs. Modules depend on this, not on Queue.
type Enqueuer interface {
	Enqueue(ctx context.Context, db DB, s Spec) error
}

// Queue enqueues jobs.
type Queue struct {
	clk clock.Clock
	ids id.Generator
}

var _ Enqueuer = (*Queue)(nil)

// NewQueue returns a Queue.
func NewQueue(clk clock.Clock, ids id.Generator) *Queue { return &Queue{clk: clk, ids: ids} }

// Enqueue adds s using db, normally the caller's transaction.
func (q *Queue) Enqueue(ctx context.Context, db DB, s Spec) error {
	if s.Kind == "" {
		return errors.New("enqueue: no job kind")
	}
	payload := []byte("{}")
	if s.Payload != nil {
		b, err := json.Marshal(s.Payload)
		if err != nil {
			return fmt.Errorf("enqueue %s: encode payload: %w", s.Kind, err)
		}
		payload = b
	}
	jobID, err := postgres.UUID(q.ids.New())
	if err != nil {
		return err //nolint:wrapcheck // Already says what is wrong.
	}
	now := q.clk.Now().UTC()
	at := s.At
	if at.IsZero() {
		at = now
	}
	err = query.New(db).Enqueue(ctx, query.EnqueueParams{
		ID: jobID, Kind: s.Kind, Key: pgtype.Text{String: s.Key, Valid: s.Key != ""}, Payload: payload,
		RunAt: ts(at), Now: ts(now),
	})
	if err != nil {
		return fmt.Errorf("enqueue %s: %w", s.Kind, err)
	}
	return nil
}

// Count is how many jobs of a kind are in a state.
type Count struct {
	Kind   string
	Queued int64 // waiting or running
	Dead   int64 // out of attempts
}

// Counts returns the queue's jobs by kind, for status.
func Counts(ctx context.Context, db DB) ([]Count, error) {
	rows, err := query.New(db).Counts(ctx)
	if err != nil {
		return nil, fmt.Errorf("count jobs: %w", err)
	}
	var out []Count
	for _, r := range rows {
		if len(out) == 0 || out[len(out)-1].Kind != r.Kind {
			out = append(out, Count{Kind: r.Kind})
		}
		c := &out[len(out)-1]
		switch r.State {
		case "queued":
			c.Queued = r.Jobs
		case "dead":
			c.Dead = r.Jobs
		}
	}
	return out, nil
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

func text(s string) pgtype.Text { return pgtype.Text{String: s, Valid: true} }
