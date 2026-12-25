//go:build integration

package upstream_test

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/catalog/store"
	"github.com/michaelwinser/airlock/internal/cp/catalog/upstream"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
)

const day = 24 * time.Hour

// TestPoll: the poller reads the releases of packages in use, records
// publish times of versions the catalog has, adds those published within
// the window that it does not, has each decided, and reads a package
// again only when it is due.
func TestPoll(t *testing.T) {
	pool, _ := pgtest.New(t)
	ctx := t.Context()
	var added, published [][]int64
	s := store.New(pool, func(_ context.Context, _ pgx.Tx, ids []int64) error { added = append(added, ids); return nil })
	s.OnPublished(func(_ context.Context, _ pgx.Tx, ids []int64) error { published = append(published, ids); return nil })
	clk := clocktest.New(t0)
	ids, err := s.Record(ctx, []catalog.Seen{
		{Ecosystem: "npm", Package: "pkg:npm/lodash", Version: "4.17.21", At: t0.Add(-time.Hour)},
		{Ecosystem: "npm", Package: "pkg:npm/down", Version: "1.0.0", At: t0.Add(-time.Hour)},
		{Ecosystem: "npm", Package: "pkg:npm/old", Version: "1.0.0", At: t0.Add(-40 * day)},
		{Ecosystem: "npm", Package: "pkg:npm/private", Version: "1.0.0", At: t0.Add(-time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}
	added = nil
	src := fakeSource{
		"pkg:npm/lodash": {
			{Version: "4.17.20", PublishedAt: t0.Add(-400 * day)}, // Old: not added.
			{Version: "4.17.21", PublishedAt: t0.Add(-300 * day), License: "MIT"},
			{Version: "4.18.0", PublishedAt: t0.Add(-2 * day), License: "MIT OR Apache-2.0"}, // New: added, with its license.
			{Version: "5.0.0-rc.1"}, // Publish time unknown: not added.
		},
		"pkg:npm/old": {{Version: "2.0.0", PublishedAt: t0.Add(-time.Hour)}}, // Not used within the window.
	}
	p := upstream.NewPoller(upstream.Options{
		Catalog: s, Source: src, Clock: clk, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Every: time.Hour, Window: 30 * day,
	})
	if n, err := p.Poll(ctx); err != nil || n != 2 {
		t.Fatalf("poll: %d %v; want lodash and private read (and down failing)", n, err)
	}
	vs, err := s.VersionsOf(ctx, "pkg:npm/lodash", "")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]time.Time{}
	for _, v := range vs {
		got[v.Version] = v.PublishedAt
	}
	if len(got) != 2 || !got["4.17.21"].Equal(t0.Add(-300*day)) || !got["4.18.0"].Equal(t0.Add(-2*day)) {
		t.Errorf("lodash versions %v", got)
	}
	if len(added) != 1 || len(added[0]) != 1 || len(published) != 1 || !slices.Equal(published[0], []int64{ids[catalog.VersionKey{Package: "pkg:npm/lodash", Version: "4.17.21"}]}) {
		t.Errorf("added %v, published %v; want 4.18.0 added and 4.17.21's time recorded", added, published)
	}
	var source, license string
	if err := pool.QueryRow(ctx, `SELECT source, license FROM catalog.versions WHERE version = '4.18.0'`).Scan(&source, &license); err != nil || source != "upstream" || license != "MIT OR Apache-2.0" {
		t.Errorf("source %q, license %q, %v", source, license, err)
	}
	if err := pool.QueryRow(ctx, `SELECT license FROM catalog.pv_versions WHERE version = '4.17.21'`).Scan(&license); err != nil || license != "MIT" {
		t.Errorf("4.17.21's license %q %v", license, err)
	}

	// Not due again yet: only the package that failed is read, and fails.
	clk.Advance(10 * time.Minute)
	if n, err := p.Poll(ctx); err == nil || n != 0 {
		t.Errorf("second poll: %d %v; want the failing package only, failing", n, err)
	}
	// Due: read again, with nothing new.
	clk.Advance(time.Hour)
	src["pkg:npm/down"] = []catalog.Release{{Version: "1.0.0", PublishedAt: t0.Add(-day)}}
	if n, err := p.Poll(ctx); err != nil || n != 3 {
		t.Errorf("third poll: %d %v; want lodash, private and down read", n, err)
	}
	if len(added) != 1 || len(published) != 2 {
		t.Errorf("added %v, published %v; want only down's time recorded", added, published)
	}
}
