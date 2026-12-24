//go:build integration

package store_test

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	catalogstore "github.com/michaelwinser/airlock/internal/cp/catalog/store"
	identitystore "github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func newStore(t *testing.T) (*store.Store, *pgxpool.Pool, string, *id.ULID) {
	t.Helper()
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	ids := id.NewULID(clk)
	idents := identitystore.New(pool, clk, ids)
	e, err := idents.CreateEdge(t.Context(), "admin", "edge-test")
	if err != nil {
		t.Fatal(err)
	}
	return store.New(pool, clk, idents, catalogstore.New(pool, nil)), pool, e.ID, ids
}

func artifact(gen *id.ULID, identity string, at time.Time) ledger.Event {
	return ledger.Event{
		ID: gen.New(), At: at, Identity: identity, Ecosystem: "npm", Kind: "artifact",
		Package: "pkg:npm/lodash", Version: "4.17.21", Filename: "lodash-4.17.21.tgz",
		Status: 200, Cache: ledger.CacheMiss, Bytes: 1000, DurationMS: 12,
		SourceIP: netip.MustParseAddr("10.0.0.7"), UserAgent: "npm/10", RequestID: "r1",
	}
}

func scalar[T any](t *testing.T, pool *pgxpool.Pool, sql string, args ...any) T {
	t.Helper()
	var v T
	if err := pool.QueryRow(t.Context(), sql, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

func TestIngest(t *testing.T) {
	s, pool, edge, gen := newStore(t)
	ctx := t.Context()

	notFound := artifact(gen, "team-a/api~b1", t0)
	notFound.Status, notFound.Version, notFound.Filename = 404, "9.9.9", "lodash-9.9.9.tgz"
	meta := artifact(gen, "team-a/api~b1", t0)
	meta.Kind, meta.Version, meta.Filename = "metadata", "", ""
	badKind := artifact(gen, "team-a/api", t0)
	badKind.Kind = "zip"
	future := artifact(gen, "team-a/api", t0.Add(2*time.Hour))
	batch := []ledger.Event{
		artifact(gen, "team-a/api~b1", t0),
		artifact(gen, "team-a/api~b1", t0.Add(time.Second)), // the same build again
		artifact(gen, "team-a/api~b2", t0.Add(time.Minute)),
		artifact(gen, "", t0),                                // anonymous
		artifact(gen, "team-a/api~b1", t0.AddDate(0, -1, 0)), // last month
		notFound, meta, badKind, future,
		{ID: "not-a-ulid"},
	}
	res, err := s.Ingest(ctx, edge, batch)
	if err != nil {
		t.Fatal(err)
	}
	if res.Accepted != 7 || res.Duplicates != 0 || len(res.Rejected) != 3 {
		t.Fatalf("result %+v, want 7 accepted, 3 rejected", res)
	}

	// Redelivery changes nothing.
	again, err := s.Ingest(ctx, edge, batch)
	if err != nil || again.Accepted != 0 || again.Duplicates != 7 {
		t.Errorf("redelivery %+v (%v), want 7 duplicates", again, err)
	}

	if n := scalar[int64](t, pool, "SELECT count(*) FROM ledger.usage_events"); n != 7 {
		t.Errorf("%d events, want 7", n)
	}
	if n := scalar[int64](t, pool, "SELECT count(*) FROM pg_inherits WHERE inhparent = 'ledger.usage_events'::regclass"); n != 2 {
		t.Errorf("%d partitions, want 2", n)
	}
	// The summary counts the project's two builds, the last one b2, and
	// ignores the anonymous fetch and the 404.
	var builds int64
	var first, last time.Time
	var lastBuild string
	if err := pool.QueryRow(ctx, `SELECT s.build_count, s.first_seen, s.last_seen, b.external_id
		FROM ledger.usage_summary s JOIN identity.builds b ON b.id = s.last_build_id`).Scan(&builds, &first, &last, &lastBuild); err != nil {
		t.Fatal(err)
	}
	if builds != 2 || !first.Equal(t0.AddDate(0, -1, 0)) || !last.Equal(t0.Add(time.Minute)) || lastBuild != "b2" {
		t.Errorf("summary builds=%d first=%v last=%v lastBuild=%s", builds, first, last, lastBuild)
	}
	if n := scalar[int64](t, pool, "SELECT count(*) FROM ledger.usage_summary"); n != 1 {
		t.Errorf("%d summary rows, want 1", n)
	}
	if n := scalar[int64](t, pool, "SELECT sum(count) FROM ledger.usage_daily"); n != 4 {
		t.Errorf("daily count %d, want 4", n)
	}
	if n := scalar[int64](t, pool, "SELECT count(*) FROM ledger.build_manifests WHERE cardinality(version_ids) = 1"); n != 2 {
		t.Errorf("%d manifests with one version, want 2", n)
	}
	if n := scalar[int64](t, pool, "SELECT count(*) FROM catalog.versions"); n != 1 {
		t.Errorf("%d versions in the catalog, want 1 (not the 404)", n)
	}
	if ip := scalar[string](t, pool, "SELECT host(source_ip) FROM ledger.usage_events WHERE identity = ''"); ip != "10.0.0.7" {
		t.Errorf("source ip %q", ip)
	}

	big := make([]ledger.Event, ledger.MaxBatch+1)
	if _, err := s.Ingest(ctx, edge, big); !errors.Is(err, ledger.ErrTooLarge) {
		t.Errorf("oversized batch: %v, want ErrTooLarge", err)
	}
}

// TestIngestConcurrent: edges redelivering overlapping batches at once
// record each event once and count each build once.
func TestIngestConcurrent(t *testing.T) {
	s, pool, edge, gen := newStore(t)
	var events []ledger.Event
	for b := range 20 {
		for v := range 5 {
			e := artifact(gen, fmt.Sprintf("team-a/api~b%d", b), t0.Add(time.Duration(b)*time.Second))
			e.Version = fmt.Sprintf("1.0.%d", v)
			events = append(events, e)
		}
	}
	var wg sync.WaitGroup
	for w := range 6 {
		wg.Go(func() {
			lo := (w % 3) * 30 // Overlapping slices.
			if _, err := s.Ingest(t.Context(), edge, events[lo:lo+40]); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if _, err := s.Ingest(t.Context(), edge, events); err != nil {
		t.Fatal(err)
	}
	if n := scalar[int64](t, pool, "SELECT count(*) FROM ledger.usage_events"); n != 100 {
		t.Errorf("%d events, want 100", n)
	}
	if n := scalar[int64](t, pool, "SELECT sum(build_count) FROM ledger.usage_summary"); n != 100 {
		t.Errorf("build count sum %d, want 100 (20 builds × 5 versions)", n)
	}
	if n := scalar[int64](t, pool, "SELECT sum(count) FROM ledger.usage_daily"); n != 100 {
		t.Errorf("daily count %d, want 100", n)
	}
}
