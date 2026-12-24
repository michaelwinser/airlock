// Package ingest keeps the advisory store current from OSV (DESIGN §6.8
// step 1). The vuln.sync job runs it on a schedule: for each ecosystem it
// bootstraps from the full export once, then reads only what changed
// since, by OSV's modified index. Modified and withdrawn advisories
// replace the stored version, which moves to the history.
package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/osv"
	"github.com/michaelwinser/airlock/internal/cp/vuln/store"
	"github.com/michaelwinser/airlock/internal/shared/obs"
)

// KindSync is the job kind that syncs every ecosystem.
const KindSync = "vuln.sync"

// Source is OSV's export (osv.Client).
type Source interface {
	Bulk(ctx context.Context, ecosystem string, fn func(raw []byte) error) error
	Changes(ctx context.Context, ecosystem string, since time.Time, limit int) ([]osv.Change, error)
	Get(ctx context.Context, ecosystem, id string) ([]byte, error)
}

// Store keeps advisories and feeds (store.Store).
type Store interface {
	Upsert(ctx context.Context, advisories []vuln.Advisory, changed store.Changed) (int, error)
	Feed(ctx context.Context, ecosystem string) (vuln.Feed, bool, error)
	Succeeded(ctx context.Context, ecosystem string, watermark time.Time) error
	Failed(ctx context.Context, ecosystem, msg string) error
}

const (
	// chunk is how many advisories are stored per transaction.
	chunk = 500
	// maxChanges is the most advisories an incremental sync fetches one
	// by one; further behind than that, it bootstraps again.
	maxChanges = 5000
)

// Options are a Syncer's dependencies.
type Options struct {
	Source     Source
	Store      Store
	Ecosystems []string // OSV names
	Log        *slog.Logger
	// Changed, if set, runs in the transaction that stores changed
	// advisories found by an incremental sync.
	Changed store.Changed
	// Bootstrapped, if set, is called after an ecosystem's bootstrap,
	// instead of Changed for each of its advisories.
	Bootstrapped func(ctx context.Context, ecosystem string) error
}

// Syncer syncs OSV into the store.
type Syncer struct{ opts Options }

// New returns a Syncer.
func New(opts Options) *Syncer { return &Syncer{opts: opts} }

// Kind is the vuln.sync job, scheduled every interval. A failed sync is
// retried twice, a minute and then two minutes later; the next interval
// tries again whatever happened.
func (s *Syncer) Kind(every time.Duration) jobs.Kind {
	return jobs.Kind{Name: KindSync, Timeout: 45 * time.Minute, MaxAttempts: 3, Backoff: time.Minute, Every: every, Handle: s.Sync}
}

// Sync syncs each ecosystem in turn. One failing does not stop the rest;
// each failure is recorded on its feed, and the job fails with them all.
func (s *Syncer) Sync(ctx context.Context, _ jobs.Job) error {
	var errs []error
	for _, eco := range s.opts.Ecosystems {
		if err := s.syncOne(ctx, eco); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", eco, err))
			if ferr := s.opts.Store.Failed(context.WithoutCancel(ctx), eco, err.Error()); ferr != nil {
				errs = append(errs, ferr)
			}
		}
	}
	return errors.Join(errs...)
}

func (s *Syncer) syncOne(ctx context.Context, eco string) error {
	feed, _, err := s.opts.Store.Feed(ctx, eco)
	if err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	if feed.Watermark.IsZero() {
		return s.bootstrap(ctx, eco)
	}
	changes, err := s.opts.Source.Changes(ctx, eco, feed.Watermark, maxChanges)
	if errors.Is(err, osv.ErrTooMany) {
		s.opts.Log.InfoContext(ctx, "vuln: feed far behind; bootstrapping again", "ecosystem", eco)
		return s.bootstrap(ctx, eco)
	}
	if err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	b := s.newBatch(eco, s.opts.Changed, feed.Watermark)
	for _, c := range changes {
		raw, err := s.opts.Source.Get(ctx, eco, c.ID)
		if err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		if err := b.add(ctx, raw); err != nil {
			return err
		}
	}
	if err := b.flush(ctx); err != nil {
		return err
	}
	if b.changed > 0 {
		s.opts.Log.InfoContext(ctx, "vuln: advisories updated", "ecosystem", eco, "changed", b.changed)
	}
	return s.opts.Store.Succeeded(ctx, eco, b.watermark) //nolint:wrapcheck // Says what failed.
}

func (s *Syncer) bootstrap(ctx context.Context, eco string) error {
	b := s.newBatch(eco, nil, time.Time{})
	if err := s.opts.Source.Bulk(ctx, eco, func(raw []byte) error { return b.add(ctx, raw) }); err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	if err := b.flush(ctx); err != nil {
		return err
	}
	if b.watermark.IsZero() { // An empty export: nothing to resume from.
		return errors.New("the export has no advisories")
	}
	if err := s.opts.Store.Succeeded(ctx, eco, b.watermark); err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	s.opts.Log.InfoContext(ctx, "vuln: feed bootstrapped", "ecosystem", eco, "advisories", b.seen, "skipped", b.skipped)
	if s.opts.Bootstrapped != nil {
		return s.opts.Bootstrapped(ctx, eco)
	}
	return nil
}

// batch collects parsed advisories and stores them a chunk at a time.
type batch struct {
	s         *Syncer
	eco       string
	changedFn store.Changed
	pending   []vuln.Advisory
	watermark time.Time
	seen      int
	skipped   int
	changed   int
}

func (s *Syncer) newBatch(eco string, changed store.Changed, watermark time.Time) *batch {
	return &batch{s: s, eco: eco, changedFn: changed, watermark: watermark}
}

func (b *batch) add(ctx context.Context, raw []byte) error {
	a, err := vuln.ParseOSV(raw)
	if err != nil { // One bad record must not stall the feed.
		b.skipped++
		b.s.opts.Log.WarnContext(ctx, "vuln: skipping an advisory OSV sent that cannot be used", "ecosystem", b.eco, obs.KeyErr, err)
		return nil
	}
	b.seen++
	if a.Modified.After(b.watermark) {
		b.watermark = a.Modified
	}
	b.pending = append(b.pending, a)
	if len(b.pending) >= chunk {
		return b.flush(ctx)
	}
	return nil
}

func (b *batch) flush(ctx context.Context) error {
	if len(b.pending) == 0 {
		return nil
	}
	n, err := b.s.opts.Store.Upsert(ctx, b.pending, b.changedFn)
	if err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	b.changed += n
	b.pending = b.pending[:0]
	return nil
}
