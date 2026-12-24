// Package store implements catalog.Service on PostgreSQL, in the catalog
// schema (migration 0004).
package store

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/catalog/store/query"
)

// Store implements catalog.Service.
type Store struct {
	pool  *pgxpool.Pool
	onNew NewVersions
}

var _ catalog.Service = (*Store)(nil)

// NewVersions is called, in the transaction that records them, with the
// IDs of versions the catalog had not seen before, so that work they
// cause (matching them against advisories) commits with them.
type NewVersions func(ctx context.Context, tx pgx.Tx, ids []int64) error

// New returns a Store on pool. onNew may be nil.
func New(pool *pgxpool.Pool, onNew NewVersions) *Store { return &Store{pool: pool, onNew: onNew} }

type artifactKey struct {
	catalog.VersionKey
	Filename string
}

// Record implements catalog.Service. It runs in one transaction, sending
// each table's upserts as one batch, in key order (see catalog.sql).
func (s *Store) Record(ctx context.Context, seen []catalog.Seen) (map[catalog.VersionKey]int64, error) {
	packages := map[string]catalog.Seen{}
	versions := map[catalog.VersionKey]time.Time{}
	artifacts := map[artifactKey]time.Time{}
	for _, x := range seen {
		if p, ok := packages[x.Package]; !ok || x.At.Before(p.At) {
			packages[x.Package] = x
		}
		vk := catalog.VersionKey{Package: x.Package, Version: x.Version}
		versions[vk] = earliest(versions, vk, x.At)
		if x.Filename != "" {
			ak := artifactKey{vk, x.Filename}
			artifacts[ak] = earliest(artifacts, ak, x.At)
		}
	}
	ids := make(map[catalog.VersionKey]int64, len(versions))
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		if err := upsertPackages(ctx, q, packages); err != nil {
			return err
		}
		inserted, err := upsertVersions(ctx, q, versions, ids)
		if err != nil {
			return err
		}
		if err := upsertArtifacts(ctx, q, artifacts, ids); err != nil {
			return err
		}
		if s.onNew != nil && len(inserted) > 0 {
			return s.onNew(ctx, tx, inserted)
		}
		return nil
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // Wrapped by the helpers.
	}
	return ids, nil
}

func upsertPackages(ctx context.Context, q *query.Queries, packages map[string]catalog.Seen) error {
	args := make([]query.UpsertPackagesParams, 0, len(packages))
	for _, p := range sortedKeys(packages, cmp.Compare[string]) {
		args = append(args, query.UpsertPackagesParams{Purl: p, Ecosystem: packages[p].Ecosystem, FirstSeenAt: ts(packages[p].At)})
	}
	return execBatch("packages", q.UpsertPackages(ctx, args))
}

// upsertVersions fills ids and returns the IDs of versions it inserted.
func upsertVersions(ctx context.Context, q *query.Queries, versions map[catalog.VersionKey]time.Time, ids map[catalog.VersionKey]int64) ([]int64, error) {
	keys := sortedKeys(versions, compareVersions)
	args := make([]query.UpsertVersionsParams, len(keys))
	for i, k := range keys {
		args[i] = query.UpsertVersionsParams{PackagePurl: k.Package, Version: k.Version, FirstSeenAt: ts(versions[k])}
	}
	var firstErr error
	var inserted []int64
	res := q.UpsertVersions(ctx, args)
	res.QueryRow(func(i int, row query.UpsertVersionsRow, err error) {
		if err != nil {
			firstErr = cmp.Or(firstErr, err)
			return
		}
		ids[keys[i]] = row.ID
		if row.Inserted {
			inserted = append(inserted, row.ID)
		}
	})
	if err := cmp.Or(firstErr, res.Close()); err != nil {
		return nil, fmt.Errorf("upsert versions: %w", err)
	}
	return inserted, nil
}

func upsertArtifacts(ctx context.Context, q *query.Queries, artifacts map[artifactKey]time.Time, ids map[catalog.VersionKey]int64) error {
	keys := sortedKeys(artifacts, func(a, b artifactKey) int {
		return cmp.Or(compareVersions(a.VersionKey, b.VersionKey), cmp.Compare(a.Filename, b.Filename))
	})
	args := make([]query.UpsertArtifactsParams, len(keys))
	for i, k := range keys {
		args[i] = query.UpsertArtifactsParams{VersionID: ids[k.VersionKey], Filename: k.Filename, FirstSeenAt: ts(artifacts[k])}
	}
	return execBatch("artifacts", q.UpsertArtifacts(ctx, args))
}

type batch interface {
	Exec(func(int, error))
	Close() error
}

func execBatch(what string, b batch) error {
	var firstErr error
	b.Exec(func(_ int, err error) { firstErr = cmp.Or(firstErr, err) })
	if err := cmp.Or(firstErr, b.Close()); err != nil {
		return fmt.Errorf("upsert %s: %w", what, err)
	}
	return nil
}

// Versions implements catalog.Service.
func (s *Store) Versions(ctx context.Context, ids []int64) ([]catalog.Version, error) {
	rows, err := query.New(s.pool).VersionsByID(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("read versions: %w", err)
	}
	out := make([]catalog.Version, len(rows))
	for i, r := range rows {
		out[i] = catalog.Version{ID: r.ID, VersionKey: catalog.VersionKey{Package: r.PackagePurl, Version: r.Version}}
	}
	return out, nil
}

// VersionsOf implements catalog.Service.
func (s *Store) VersionsOf(ctx context.Context, pkg, version string) ([]catalog.Version, error) {
	rows, err := query.New(s.pool).VersionsOf(ctx, query.VersionsOfParams{PackagePurl: pkg, Version: version})
	if err != nil {
		return nil, fmt.Errorf("read versions: %w", err)
	}
	out := make([]catalog.Version, len(rows))
	for i, r := range rows {
		out[i] = catalog.Version{ID: r.ID, VersionKey: catalog.VersionKey{Package: r.PackagePurl, Version: r.Version}}
	}
	return out, nil
}

// VersionsAfter implements catalog.Service.
func (s *Store) VersionsAfter(ctx context.Context, after int64, limit int) ([]catalog.Version, error) {
	rows, err := query.New(s.pool).VersionsAfter(ctx, query.VersionsAfterParams{After: after, Max: int32(min(limit, 10000))}) //nolint:gosec // G115: capped.
	if err != nil {
		return nil, fmt.Errorf("read versions: %w", err)
	}
	out := make([]catalog.Version, len(rows))
	for i, r := range rows {
		out[i] = catalog.Version{ID: r.ID, VersionKey: catalog.VersionKey{Package: r.PackagePurl, Version: r.Version}}
	}
	return out, nil
}

func compareVersions(a, b catalog.VersionKey) int {
	return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.Version, b.Version))
}

func earliest[K comparable](m map[K]time.Time, k K, t time.Time) time.Time {
	if prev, ok := m[k]; ok && prev.Before(t) {
		return prev
	}
	return t
}

func sortedKeys[K comparable, V any](m map[K]V, compare func(a, b K) int) []K {
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compare)
	return keys
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t.UTC(), Valid: true} }
