// Package store keeps the vuln module's advisories and feed state in
// PostgreSQL, in the vuln schema (migration 0010).
package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/store/query"
	"github.com/michaelwinser/airlock/internal/shared/clock"
)

// Store keeps advisories and feeds.
type Store struct {
	pool *pgxpool.Pool
	clk  clock.Clock
}

// New returns a Store on pool.
func New(pool *pgxpool.Pool, clk clock.Clock) *Store { return &Store{pool: pool, clk: clk} }

// Changed is called, inside the transaction that stores them, with the
// IDs of advisories that were new or newer than the stored version.
type Changed func(ctx context.Context, tx pgx.Tx, ids []string) error

// Upsert stores advisories in one transaction: new ones are inserted, and
// newer versions of stored ones replace them, the old version moving to
// the history. Older or identical versions are ignored. It returns how
// many changed.
func (s *Store) Upsert(ctx context.Context, advisories []vuln.Advisory, changed Changed) (int, error) {
	advisories = newestOnce(advisories)
	if len(advisories) == 0 {
		return 0, nil
	}
	now := ts(s.clk.Now())
	var ids []string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		archive := make([]query.ArchiveAdvisoryParams, len(advisories))
		upsert := make([]query.UpsertAdvisoryParams, len(advisories))
		for i, a := range advisories {
			archive[i] = query.ArchiveAdvisoryParams{AdvisoryID: a.ID, Newer: ts(a.Modified), Now: now}
			upsert[i] = upsertParams(a, now)
		}
		if err := execBatch("archive advisories", q.ArchiveAdvisory(ctx, archive)); err != nil {
			return err
		}
		var err error
		ids, err = upsertBatch(ctx, q, upsert)
		if err != nil {
			return err
		}
		if err := setPackages(ctx, q, advisories, ids); err != nil {
			return err
		}
		if changed != nil && len(ids) > 0 {
			return changed(ctx, tx, ids)
		}
		return nil
	})
	if err != nil {
		return 0, err //nolint:wrapcheck // Wrapped inside.
	}
	return len(ids), nil
}

// newestOnce keeps each ID's newest version, sorted by ID so concurrent
// writers lock rows in the same order.
func newestOnce(in []vuln.Advisory) []vuln.Advisory {
	byID := make(map[string]vuln.Advisory, len(in))
	for _, a := range in {
		if old, ok := byID[a.ID]; !ok || a.Modified.After(old.Modified) {
			byID[a.ID] = a
		}
	}
	out := make([]vuln.Advisory, 0, len(byID))
	for _, a := range byID {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b vuln.Advisory) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func upsertParams(a vuln.Advisory, now pgtype.Timestamptz) query.UpsertAdvisoryParams {
	p := query.UpsertAdvisoryParams{
		ID: a.ID, Modified: ts(a.Modified), Published: optional(a.Published), Withdrawn: optional(a.Withdrawn),
		Summary: a.Summary, Severity: a.Severity, Aliases: a.Aliases, Doc: a.Doc, Now: now,
	}
	if p.Aliases == nil {
		p.Aliases = []string{}
	}
	if a.CVSS != nil {
		p.CvssScore = pgtype.Float4{Float32: float32(*a.CVSS), Valid: true}
	}
	return p
}

func upsertBatch(ctx context.Context, q *query.Queries, args []query.UpsertAdvisoryParams) ([]string, error) {
	var ids []string
	var firstErr error
	res := q.UpsertAdvisory(ctx, args)
	res.QueryRow(func(_ int, id string, err error) {
		switch {
		case errors.Is(err, pgx.ErrNoRows): // Not newer: unchanged.
		case err != nil:
			firstErr = cmp.Or(firstErr, err)
		default:
			ids = append(ids, id)
		}
	})
	if err := cmp.Or(firstErr, res.Close()); err != nil {
		return nil, fmt.Errorf("upsert advisories: %w", err)
	}
	return ids, nil
}

func setPackages(ctx context.Context, q *query.Queries, advisories []vuln.Advisory, changed []string) error {
	if len(changed) == 0 {
		return nil
	}
	byID := make(map[string]vuln.Advisory, len(advisories))
	for _, a := range advisories {
		byID[a.ID] = a
	}
	set := make([]query.SetAdvisoryPackagesParams, 0, len(changed))
	for _, id := range changed {
		if pkgs := byID[id].Packages; len(pkgs) > 0 {
			set = append(set, query.SetAdvisoryPackagesParams{AdvisoryID: id, PackagePurls: pkgs})
		}
	}
	if err := execBatch("clear advisory packages", q.ClearAdvisoryPackages(ctx, changed)); err != nil {
		return err
	}
	return execBatch("set advisory packages", q.SetAdvisoryPackages(ctx, set))
}

type batch interface {
	Exec(f func(int, error))
	Close() error
}

func execBatch(what string, b batch) error {
	var firstErr error
	b.Exec(func(_ int, err error) { firstErr = cmp.Or(firstErr, err) })
	if err := cmp.Or(firstErr, b.Close()); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

// Feed returns one feed's state; ok is false if it was never synced.
func (s *Store) Feed(ctx context.Context, ecosystem string) (vuln.Feed, bool, error) {
	row, err := query.New(s.pool).Feed(ctx, ecosystem)
	if errors.Is(err, pgx.ErrNoRows) {
		return vuln.Feed{Ecosystem: ecosystem}, false, nil
	}
	if err != nil {
		return vuln.Feed{}, false, fmt.Errorf("read feed %s: %w", ecosystem, err)
	}
	return feed(row), true, nil
}

// Feeds returns every feed's state, and how many advisories are stored.
func (s *Store) Feeds(ctx context.Context) ([]vuln.Feed, int64, error) {
	q := query.New(s.pool)
	rows, err := q.Feeds(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("read feeds: %w", err)
	}
	n, err := q.AdvisoryCount(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("count advisories: %w", err)
	}
	out := make([]vuln.Feed, len(rows))
	for i, r := range rows {
		out[i] = feed(r)
	}
	return out, n, nil
}

// Succeeded records a successful sync that read up to watermark.
func (s *Store) Succeeded(ctx context.Context, ecosystem string, watermark time.Time) error {
	err := query.New(s.pool).FeedSucceeded(ctx, query.FeedSucceededParams{Ecosystem: ecosystem, Watermark: optional(watermark), Now: ts(s.clk.Now())})
	if err != nil {
		return fmt.Errorf("record feed %s: %w", ecosystem, err)
	}
	return nil
}

// Failed records a failed sync attempt.
func (s *Store) Failed(ctx context.Context, ecosystem, msg string) error {
	err := query.New(s.pool).FeedFailed(ctx, query.FeedFailedParams{
		Ecosystem: ecosystem, Now: ts(s.clk.Now()), LastError: pgtype.Text{String: msg, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("record feed %s: %w", ecosystem, err)
	}
	return nil
}

func feed(r query.VulnFeed) vuln.Feed {
	return vuln.Feed{
		Ecosystem: r.Ecosystem, Watermark: r.Watermark.Time, BootstrappedAt: r.BootstrappedAt.Time,
		SyncedAt: r.SyncedAt.Time, AttemptedAt: r.AttemptedAt.Time, LastError: r.LastError.String,
	}
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t.UTC(), Valid: true} }

func optional(t time.Time) pgtype.Timestamptz {
	if t.IsZero() {
		return pgtype.Timestamptz{}
	}
	return ts(t)
}
