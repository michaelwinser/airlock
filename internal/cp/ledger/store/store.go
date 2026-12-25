// Package store implements ledger.Service on PostgreSQL, in the ledger
// schema (migration 0005).
package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

// Store implements ledger.Service.
type Store struct {
	hot      time.Duration
	pool     *pgxpool.Pool
	clk      clock.Clock
	identity identity.Service
	catalog  catalog.Service

	mu         sync.Mutex // guards partitions
	partitions map[time.Time]bool
}

var _ ledger.Service = (*Store)(nil)

// New returns a Store on pool that records projects and builds in ids and
// packages in cat.
func New(pool *pgxpool.Pool, clk clock.Clock, ids identity.Service, cat catalog.Service) *Store {
	return &Store{pool: pool, clk: clk, identity: ids, catalog: cat, partitions: map[time.Time]bool{}}
}

// SetHot sets ledger.hot, before ingest starts. Events older than it are
// refused, so the archive sweep never drops a month that can still get
// events. Zero keeps the default window (90 days).
func (s *Store) SetHot(d time.Duration) { s.hot = d }

// oldest is how old an event may be.
func (s *Store) oldest() time.Duration {
	if s.hot > 0 && s.hot < maxAge {
		return s.hot
	}
	return maxAge
}

// row is a valid event with the IDs it resolves to.
type row struct {
	ledger.Event
	uid       pgtype.UUID
	project   pgtype.UUID
	build     pgtype.UUID
	versionID int64
}

// Ingest implements ledger.Service.
func (s *Store) Ingest(ctx context.Context, edgeID string, events []ledger.Event) (ledger.Result, error) {
	if len(events) > ledger.MaxBatch {
		return ledger.Result{}, fmt.Errorf("%w: %d, more than %d", ledger.ErrTooLarge, len(events), ledger.MaxBatch)
	}
	edge, err := postgres.UUID(edgeID)
	if err != nil {
		return ledger.Result{}, fmt.Errorf("edge id: %w", err)
	}
	now := s.clk.Now().UTC()
	rows, res := validate(events, now, s.oldest())
	if len(rows) == 0 {
		return res, nil
	}
	if err := s.resolve(ctx, rows); err != nil {
		return ledger.Result{}, err
	}
	if err := s.ensurePartitions(ctx, rows); err != nil {
		return ledger.Result{}, err
	}
	var accepted, anomalies int
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		fresh, err := insertEvents(ctx, q, edge, now, rows)
		if err != nil {
			return err
		}
		accepted = len(fresh)
		if err := rollUp(ctx, q, fresh); err != nil {
			return err
		}
		anomalies, err = flagNetworks(ctx, q, now, fresh)
		return err
	})
	if err != nil {
		return ledger.Result{}, err //nolint:wrapcheck // Wrapped by the helpers.
	}
	res.Accepted, res.Anomalies = accepted, anomalies
	res.Duplicates += len(rows) - accepted
	return res, nil
}

// servedPath is where an artifact was served whole, for rescans: only
// for a 200 with a file name.
func servedPath(e ledger.Event) string {
	if e.Kind != "artifact" || e.Status != http.StatusOK || e.Filename == "" {
		return ""
	}
	return e.Path
}

// resolve fills in project, build and version IDs, creating identity and
// catalog rows as needed. Both are idempotent, so a batch that fails
// later and is redelivered finds them in place.
func (s *Store) resolve(ctx context.Context, rows []row) error {
	var ids []shared.Identity
	var seen []catalog.Seen
	for _, r := range rows {
		if r.Identity != "" {
			id, _ := shared.Parse(r.Identity) // validate checked it.
			ids = append(ids, id)
		}
		if counts(r.Event) {
			seen = append(seen, catalog.Seen{Ecosystem: r.Ecosystem, Package: r.Package, Version: r.Version, Filename: r.Filename, Path: servedPath(r.Event), At: r.At})
		}
	}
	observed, err := s.identity.Observe(ctx, ids)
	if err != nil {
		return fmt.Errorf("observe identities: %w", err)
	}
	versions, err := s.catalog.Record(ctx, seen)
	if err != nil {
		return fmt.Errorf("record packages: %w", err)
	}
	for i := range rows {
		r := &rows[i]
		if r.Identity != "" {
			id, _ := shared.Parse(r.Identity)
			o := observed[id]
			if r.project, err = postgres.UUID(o.ProjectID); err != nil {
				return fmt.Errorf("project id: %w", err)
			}
			if o.BuildID != "" {
				if r.build, err = postgres.UUID(o.BuildID); err != nil {
					return fmt.Errorf("build id: %w", err)
				}
			}
		}
		r.versionID = versions[catalog.VersionKey{Package: r.Package, Version: r.Version}]
	}
	return nil
}

// counts reports whether an event is usage: a package version served.
// Failed requests are recorded as events but not in the catalog or the
// rollups.
func counts(e ledger.Event) bool {
	return e.Kind == "artifact" && e.Package != "" && e.Version != "" && e.Status >= 200 && e.Status < 300
}

// ensurePartitions creates the monthly partitions the rows fall in. It
// runs outside the ingest transaction: DDL locks the parent table.
func (s *Store) ensurePartitions(ctx context.Context, rows []row) error {
	months := map[time.Time]bool{}
	for _, r := range rows {
		months[time.Date(r.At.Year(), r.At.Month(), 1, 0, 0, 0, 0, time.UTC)] = true
	}
	for m := range months {
		s.mu.Lock()
		known := s.partitions[m]
		s.mu.Unlock()
		if known {
			continue
		}
		sql := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS ledger.usage_events_%s PARTITION OF ledger.usage_events
			FOR VALUES FROM ('%s') TO ('%s')`, m.Format("2006_01"), m.Format(time.DateOnly), m.AddDate(0, 1, 0).Format(time.DateOnly))
		_, err := s.pool.Exec(ctx, sql)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42P07" { // Created concurrently: IF NOT EXISTS is not atomic.
			err = nil
		}
		if err != nil {
			return fmt.Errorf("create partition for %s: %w", m.Format("2006-01"), err)
		}
		s.mu.Lock()
		s.partitions[m] = true
		s.mu.Unlock()
	}
	return nil
}

func insertEvents(ctx context.Context, q *query.Queries, edge pgtype.UUID, now time.Time, rows []row) ([]row, error) {
	var p query.InsertEventsParams
	p.ReceivedAt, p.EdgeID = ts(now), edge
	for _, r := range rows {
		ip := ""
		if r.SourceIP.IsValid() {
			ip = r.SourceIP.String()
		}
		p.Ids = append(p.Ids, r.uid)
		p.Ats = append(p.Ats, ts(r.At))
		p.Identities = append(p.Identities, r.Identity)
		p.ProjectIds = append(p.ProjectIds, r.project)
		p.BuildIds = append(p.BuildIds, r.build)
		p.Ecosystems = append(p.Ecosystems, r.Ecosystem)
		p.Kinds = append(p.Kinds, r.Kind)
		p.Purls = append(p.Purls, r.Package)
		p.Versions = append(p.Versions, r.Version)
		p.VersionIds = append(p.VersionIds, r.versionID)
		p.Filenames = append(p.Filenames, r.Filename)
		p.Statuses = append(p.Statuses, int32(r.Status)) //nolint:gosec // G115: validate bounds it to 100–599.
		p.Caches = append(p.Caches, r.Cache)
		p.ByteCounts = append(p.ByteCounts, r.Bytes)
		p.Durations = append(p.Durations, r.DurationMS)
		p.SourceIps = append(p.SourceIps, ip)
		p.UserAgents = append(p.UserAgents, r.UserAgent)
		p.RequestIds = append(p.RequestIds, r.RequestID)
	}
	ids, err := q.InsertEvents(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("insert events: %w", err)
	}
	isNew := make(map[pgtype.UUID]bool, len(ids))
	for _, id := range ids {
		isNew[id] = true
	}
	fresh := make([]row, 0, len(ids))
	for _, r := range rows {
		if isNew[r.uid] {
			fresh = append(fresh, r)
		}
	}
	return fresh, nil
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t.UTC(), Valid: true} }

func compareUUID(a, b pgtype.UUID) int { return bytes.Compare(a.Bytes[:], b.Bytes[:]) }

func sortedKeys[K comparable, V any](m map[K]V, compare func(a, b K) int) []K {
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compare)
	return keys
}
