//go:build integration

package store_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/catalog/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func TestRecord(t *testing.T) {
	pool, _ := pgtest.New(t)
	var news [][]int64
	s := store.New(pool, func(_ context.Context, _ pgx.Tx, ids []int64) error { news = append(news, ids); return nil })
	ctx := t.Context()

	lodash := catalog.VersionKey{Package: "pkg:npm/lodash", Version: "4.17.21"}
	seen := []catalog.Seen{
		{Ecosystem: "npm", Package: lodash.Package, Version: lodash.Version, Filename: "lodash-4.17.21.tgz", At: t0.Add(time.Minute)},
		{Ecosystem: "npm", Package: lodash.Package, Version: lodash.Version, Filename: "lodash-4.17.21.tgz", At: t0},
		{Ecosystem: "npm", Package: lodash.Package, Version: "4.17.20", At: t0},
		{Ecosystem: "cargo", Package: "pkg:cargo/serde", Version: "1.0.0", Filename: "serde-1.0.0.crate", At: t0},
	}
	ids, err := s.Record(ctx, seen)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 3 || ids[lodash] == 0 {
		t.Fatalf("ids %v, want 3", ids)
	}
	if len(news) != 1 || len(news[0]) != 3 {
		t.Errorf("new versions reported %v, want all 3", news)
	}
	// Recording again, later and earlier, keeps the IDs and the earliest time.
	again, err := s.Record(ctx, []catalog.Seen{{Ecosystem: "npm", Package: lodash.Package, Version: lodash.Version, Filename: "lodash-4.17.21.tgz", At: t0.Add(-time.Hour)}})
	if err != nil || again[lodash] != ids[lodash] {
		t.Errorf("again %v (%v), want ID %d", again, err, ids[lodash])
	}
	if len(news) != 1 {
		t.Errorf("a version seen again was reported new: %v", news)
	}
	page, err := s.VersionsAfter(ctx, 0, 2)
	if err != nil || len(page) != 2 || page[0].ID >= page[1].ID {
		t.Errorf("VersionsAfter page %+v, %v", page, err)
	}
	if rest, err := s.VersionsAfter(ctx, page[1].ID, 2); err != nil || len(rest) != 1 {
		t.Errorf("VersionsAfter rest %+v, %v", rest, err)
	}
	var pkg, ver, art time.Time
	if err := pool.QueryRow(ctx, `SELECT p.first_seen_at, v.first_seen_at, a.first_seen_at
		FROM catalog.packages p JOIN catalog.versions v ON v.package_purl = p.purl
		JOIN catalog.artifacts a ON a.version_id = v.id WHERE v.id = $1`, ids[lodash]).Scan(&pkg, &ver, &art); err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]time.Time{"package": pkg, "version": ver, "artifact": art} {
		if !got.Equal(t0.Add(-time.Hour)) {
			t.Errorf("%s first seen %v, want %v", name, got, t0.Add(-time.Hour))
		}
	}

	vs, err := s.Versions(ctx, []int64{ids[lodash], 999999})
	if err != nil || len(vs) != 1 || vs[0].VersionKey != lodash {
		t.Errorf("Versions %+v (%v)", vs, err)
	}
	if ids, err := s.Record(ctx, nil); err != nil || len(ids) != 0 {
		t.Errorf("empty Record: %v %v", ids, err)
	}
}

// TestRecordConcurrent: overlapping batches from many edges at once
// neither deadlock nor disagree on IDs.
func TestRecordConcurrent(t *testing.T) {
	pool, _ := pgtest.New(t)
	s := store.New(pool, nil)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		seen = map[catalog.VersionKey]map[int64]bool{}
	)
	for w := range 8 {
		wg.Go(func() {
			ids, err := s.Record(t.Context(), packages(50, w%2 == 1))
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for k, id := range ids {
				if seen[k] == nil {
					seen[k] = map[int64]bool{}
				}
				seen[k][id] = true
			}
		})
	}
	wg.Wait()
	for k, ids := range seen {
		if len(ids) != 1 {
			t.Errorf("%v has IDs %v, want one", k, ids)
		}
	}
	if len(seen) != 50 {
		t.Errorf("%d versions, want 50", len(seen))
	}
}

// packages returns n versions to record, in reverse order if asked, so
// that writers go in opposite orders.
func packages(n int, reverse bool) []catalog.Seen {
	var batch []catalog.Seen
	for i := range n {
		if reverse {
			i = n - 1 - i
		}
		batch = append(batch, catalog.Seen{Ecosystem: "npm", Package: fmt.Sprintf("pkg:npm/p%02d", i), Version: "1.0.0", At: t0})
	}
	return batch
}

// TestArtifactPaths: an artifact keeps the latest path it was served at,
// whatever order the reports arrive in; versions without one are left out.
func TestArtifactPaths(t *testing.T) {
	pool, _ := pgtest.New(t)
	s := store.New(pool, nil)
	ctx := t.Context()
	const pkg = "pkg:pypi/requests"
	seen := func(file, path string, at time.Time) catalog.Seen {
		return catalog.Seen{Ecosystem: "pypi", Package: pkg, Version: "2.0.0", Filename: file, Path: path, At: at}
	}
	ids, err := s.Record(ctx, []catalog.Seen{
		seen("requests-2.0.0.tar.gz", "/pypi/packages/aa/requests-2.0.0.tar.gz", t0),
		seen("requests-2.0.0-py3-none-any.whl", "/pypi/packages/bb/requests-2.0.0-py3-none-any.whl", t0.Add(time.Minute)),
		{Ecosystem: "pypi", Package: pkg, Version: "1.0.0", Filename: "requests-1.0.0.tar.gz", At: t0},
	})
	if err != nil {
		t.Fatal(err)
	}
	v2, v1 := ids[catalog.VersionKey{Package: pkg, Version: "2.0.0"}], ids[catalog.VersionKey{Package: pkg, Version: "1.0.0"}]
	// An older report, arriving late, does not move the path back.
	if _, err := s.Record(ctx, []catalog.Seen{seen("requests-2.0.0-py3-none-any.whl", "/pypi/packages/old/requests-2.0.0-py3-none-any.whl", t0)}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ArtifactPaths(ctx, []int64{v1, v2})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[v2] != (catalog.Artifact{Filename: "requests-2.0.0-py3-none-any.whl", Path: "/pypi/packages/bb/requests-2.0.0-py3-none-any.whl"}) {
		t.Errorf("paths %+v", got)
	}
	// A newer one moves it.
	if _, err := s.Record(ctx, []catalog.Seen{seen("requests-2.0.0.tar.gz", "/pypi/packages/cc/requests-2.0.0.tar.gz", t0.Add(time.Hour))}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ArtifactPaths(ctx, []int64{v2}); got[v2].Path != "/pypi/packages/cc/requests-2.0.0.tar.gz" {
		t.Errorf("after a newer report: %+v", got)
	}
}
