// Package index builds the snapshot's advisory index (DESIGN §7.4): every
// advisory that is not withdrawn, by package, with the versions and
// ranges it affects, so admission can match versions the control plane
// has never seen. It is a snapshot part, served on its own by digest,
// because it is large and changes only when advisories do.
//
// Failure behavior (ARCH-FAIL-1): it reads only the control plane's own
// database. A failed build is retried by the queue; until one succeeds,
// snapshots name the previous index.
package index

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// Kind is the job kind that builds the index; it is keyed, so changes
// arriving while it runs make it run once more, not once each.
const Kind = "policy.advisory_index"

// Source is what the index is built from: the vuln module.
type Source interface {
	IndexAdvisories(ctx context.Context, fn func(pkg string, a snapshot.IndexedAdvisory) error) error
}

// Store keeps the index as a snapshot part.
type Store interface {
	PutAdvisoryIndex(ctx context.Context, body []byte) (digest string, isNew bool, err error)
}

// Indexer builds the index.
type Indexer struct {
	source Source
	store  Store
	queue  *jobs.Queue
	log    *slog.Logger
}

// New returns an Indexer.
func New(source Source, store Store, queue *jobs.Queue, log *slog.Logger) *Indexer {
	return &Indexer{source: source, store: store, queue: queue, log: log}
}

// Kind is the job kind the Indexer handles.
func (x *Indexer) Kind() jobs.Kind {
	return jobs.Kind{Name: Kind, Timeout: 15 * time.Minute, MaxAttempts: 5, Backoff: time.Minute, Handle: func(ctx context.Context, _ jobs.Job) error {
		return x.Build(ctx)
	}}
}

// Enqueue has the index built again, in the caller's transaction.
func (x *Indexer) Enqueue(ctx context.Context, db jobs.DB) error {
	return x.queue.Enqueue(ctx, db, jobs.Spec{Kind: Kind, Key: "index"}) //nolint:wrapcheck // Says what failed.
}

// Build builds the index and stores it if it changed.
func (x *Indexer) Build(ctx context.Context) error {
	idx := snapshot.AdvisoryIndex{Schema: snapshot.AdvisorySchema, Packages: map[string][]snapshot.IndexedAdvisory{}}
	n := 0
	err := x.source.IndexAdvisories(ctx, func(pkg string, a snapshot.IndexedAdvisory) error {
		idx.Packages[pkg] = append(idx.Packages[pkg], a)
		n++
		return nil
	})
	if err != nil {
		return fmt.Errorf("build advisory index: %w", err)
	}
	body, err := json.Marshal(idx) // Map keys sorted, lists in advisory ID order: the same input gives the same bytes.
	if err != nil {
		return fmt.Errorf("encode advisory index: %w", err)
	}
	digest, isNew, err := x.store.PutAdvisoryIndex(ctx, body)
	if err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	if isNew {
		x.log.InfoContext(ctx, "policy: advisory index built", "advisories", n, "packages", len(idx.Packages), "bytes", len(body), "digest", digest)
	}
	return nil
}
