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
	pool        *pgxpool.Pool
	onNew       NewVersions
	onPublished NewVersions
}

var _ catalog.Service = (*Store)(nil)

// NewVersions is called, in the transaction that records them, with the
// IDs of versions the catalog had not seen before, so that work they
// cause (matching them against advisories) commits with them.
type NewVersions func(ctx context.Context, tx pgx.Tx, ids []int64) error

// New returns a Store on pool. onNew may be nil.
func New(pool *pgxpool.Pool, onNew NewVersions) *Store { return &Store{pool: pool, onNew: onNew} }

// OnPublished sets what runs, in the transaction that records them, with
// the IDs of versions whose publish time was recorded or changed: having
// them decided again, since version.published is a fact.
func (s *Store) OnPublished(f NewVersions) { s.onPublished = f }

type artifactKey struct {
	catalog.VersionKey
	Filename string
}

// Record implements catalog.Service. It runs in one transaction, sending
// each table's upserts as one batch, in key order (see catalog.sql).
func (s *Store) Record(ctx context.Context, seen []catalog.Seen) (map[catalog.VersionKey]int64, error) {
	packages := map[string]catalog.Seen{}
	versions := map[catalog.VersionKey]time.Time{}
	artifacts := map[artifactKey]seenArtifact{}
	for _, x := range seen {
		if p, ok := packages[x.Package]; !ok || x.At.Before(p.At) {
			packages[x.Package] = x
		}
		vk := catalog.VersionKey{Package: x.Package, Version: x.Version}
		versions[vk] = earliest(versions, vk, x.At)
		if x.Filename != "" {
			artifacts[artifactKey{vk, x.Filename}] = artifacts[artifactKey{vk, x.Filename}].add(x)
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

// seenArtifact is when an artifact was first seen in a batch, and the
// latest path it was served at.
type seenArtifact struct {
	first, pathAt time.Time
	path          string
}

func (a seenArtifact) add(x catalog.Seen) seenArtifact {
	if a.first.IsZero() || x.At.Before(a.first) {
		a.first = x.At
	}
	if x.Path != "" && !x.At.Before(a.pathAt) {
		a.path, a.pathAt = x.Path, x.At
	}
	return a
}

func upsertArtifacts(ctx context.Context, q *query.Queries, artifacts map[artifactKey]seenArtifact, ids map[catalog.VersionKey]int64) error {
	keys := sortedKeys(artifacts, func(a, b artifactKey) int {
		return cmp.Or(compareVersions(a.VersionKey, b.VersionKey), cmp.Compare(a.Filename, b.Filename))
	})
	args := make([]query.UpsertArtifactsParams, len(keys))
	for i, k := range keys {
		a := artifacts[k]
		args[i] = query.UpsertArtifactsParams{VersionID: ids[k.VersionKey], Filename: k.Filename, FirstSeenAt: ts(a.first), Path: a.path}
		if a.path != "" {
			args[i].PathAt = ts(a.pathAt)
		}
	}
	return execBatch("artifacts", q.UpsertArtifacts(ctx, args))
}

// ArtifactPaths implements catalog.Service.
func (s *Store) ArtifactPaths(ctx context.Context, ids []int64) (map[int64]catalog.Artifact, error) {
	rows, err := query.New(s.pool).ArtifactPaths(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("artifact paths: %w", err)
	}
	out := make(map[int64]catalog.Artifact, len(rows))
	for _, r := range rows {
		out[r.VersionID] = catalog.Artifact{Filename: r.Filename, Path: r.Path}
	}
	return out, nil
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
	return versionsOut(rows, func(r query.VersionsByIDRow) query.VersionsByIDRow { return r }), nil
}

// VersionsOf implements catalog.Service.
func (s *Store) VersionsOf(ctx context.Context, pkg, version string) ([]catalog.Version, error) {
	rows, err := query.New(s.pool).VersionsOf(ctx, query.VersionsOfParams{PackagePurl: pkg, Version: version})
	if err != nil {
		return nil, fmt.Errorf("read versions: %w", err)
	}
	return versionsOut(rows, func(r query.VersionsOfRow) query.VersionsByIDRow { return query.VersionsByIDRow(r) }), nil
}

// VersionsAfter implements catalog.Service.
func (s *Store) VersionsAfter(ctx context.Context, after int64, limit int) ([]catalog.Version, error) {
	rows, err := query.New(s.pool).VersionsAfter(ctx, query.VersionsAfterParams{After: after, Max: int32(min(limit, 10000))}) //nolint:gosec // G115: capped.
	if err != nil {
		return nil, fmt.Errorf("read versions: %w", err)
	}
	return versionsOut(rows, func(r query.VersionsAfterRow) query.VersionsByIDRow { return query.VersionsByIDRow(r) }), nil
}

func versionsOut[R any](rows []R, row func(R) query.VersionsByIDRow) []catalog.Version {
	out := make([]catalog.Version, len(rows))
	for i, x := range rows {
		r := row(x)
		out[i] = catalog.Version{ID: r.ID, VersionKey: catalog.VersionKey{Package: r.PackagePurl, Version: r.Version}}
		if r.PublishedAt.Valid {
			out[i].PublishedAt = r.PublishedAt.Time.UTC()
		}
	}
	return out
}

// PackagesToPoll implements catalog.Service.
func (s *Store) PackagesToPoll(ctx context.Context, usedSince, polledBefore time.Time, limit int) ([]string, error) {
	out, err := query.New(s.pool).PackagesToPoll(ctx, query.PackagesToPollParams{
		UsedSince: ts(usedSince), PolledBefore: ts(polledBefore), Max: int32(min(limit, 10000)), //nolint:gosec // G115: capped.
	})
	if err != nil {
		return nil, fmt.Errorf("read packages to poll: %w", err)
	}
	return out, nil
}

// maxLicense is the longest license recorded; longer ones (a license's
// text, not its name) are left out.
const maxLicense = 256

// releaseArgs are a package's releases with publish times, as query
// arguments: all of them, and those published since addSince.
type releaseArgs struct {
	known, fresh     []string
	knownAt, freshAt []pgtype.Timestamptz
	// licensed and licenses are the versions the registry gave a license.
	licensed, licenses []string
}

func argsOf(releases []catalog.Release, addSince time.Time) releaseArgs {
	var a releaseArgs
	for _, r := range releases {
		if r.Version != "" && r.License != "" && len(r.License) <= maxLicense {
			a.licensed, a.licenses = append(a.licensed, r.Version), append(a.licenses, r.License)
		}
		if r.Version == "" || r.PublishedAt.IsZero() {
			continue
		}
		a.known, a.knownAt = append(a.known, r.Version), append(a.knownAt, ts(r.PublishedAt))
		if !r.PublishedAt.Before(addSince) {
			a.fresh, a.freshAt = append(a.fresh, r.Version), append(a.freshAt, ts(r.PublishedAt))
		}
	}
	return a
}

// RecordReleases implements catalog.Service, in one transaction: new
// versions are matched and decided as those edges serve are, and
// versions whose publish time changed are decided again.
func (s *Store) RecordReleases(ctx context.Context, pkg string, releases []catalog.Release, addSince, at time.Time) (catalog.Recorded, error) {
	a := argsOf(releases, addSince)
	var out catalog.Recorded
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		var err error
		if out.Published, err = q.SetPublished(ctx, query.SetPublishedParams{PackagePurl: pkg, Versions: a.known, Published: a.knownAt}); err != nil {
			return fmt.Errorf("record publish times: %w", err)
		}
		if len(a.fresh) > 0 {
			if out.Added, err = q.InsertReleases(ctx, query.InsertReleasesParams{PackagePurl: pkg, At: ts(at), Versions: a.fresh, Published: a.freshAt}); err != nil {
				return fmt.Errorf("add releases: %w", err)
			}
		}
		// After adding releases, so new ones get theirs. A license change
		// decides nothing again: no rule reads licenses yet.
		if len(a.licensed) > 0 {
			if err := q.SetLicenses(ctx, query.SetLicensesParams{PackagePurl: pkg, Versions: a.licensed, Licenses: a.licenses}); err != nil {
				return fmt.Errorf("record licenses: %w", err)
			}
		}
		if err := q.MarkPolled(ctx, query.MarkPolledParams{At: ts(at), Purl: pkg}); err != nil {
			return fmt.Errorf("mark polled: %w", err)
		}
		return s.tell(ctx, tx, out)
	})
	if err != nil {
		return catalog.Recorded{}, fmt.Errorf("record releases of %s: %w", pkg, err)
	}
	return out, nil
}

// tell runs the hooks for what RecordReleases changed.
func (s *Store) tell(ctx context.Context, tx pgx.Tx, r catalog.Recorded) error {
	if s.onNew != nil && len(r.Added) > 0 {
		if err := s.onNew(ctx, tx, r.Added); err != nil {
			return err
		}
	}
	if s.onPublished != nil && len(r.Published) > 0 {
		return s.onPublished(ctx, tx, r.Published)
	}
	return nil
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
