package ingest_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/ingest"
	"github.com/michaelwinser/airlock/internal/cp/vuln/osv"
	"github.com/michaelwinser/airlock/internal/cp/vuln/store"
)

var t0 = time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)

func record(id string, modified time.Time) string {
	return fmt.Sprintf(`{"id":%q,"modified":%q,"affected":[{"package":{"ecosystem":"npm","name":"left-pad"}}]}`, id, modified.Format(time.RFC3339))
}

type fakeSource struct {
	records map[string]string // id -> JSON
	index   []osv.Change      // newest first
	down    bool
	bulks   int
}

func (f *fakeSource) Bulk(_ context.Context, _ string, fn func([]byte) error) error {
	if f.down {
		return errors.New("osv unreachable")
	}
	f.bulks++
	for _, r := range f.records {
		if err := fn([]byte(r)); err != nil {
			return err
		}
	}
	return fn([]byte(`{"not":"an advisory"}`))
}

func (f *fakeSource) Changes(_ context.Context, _ string, since time.Time, limit int) ([]osv.Change, error) {
	if f.down {
		return nil, errors.New("osv unreachable")
	}
	var out []osv.Change
	for _, c := range f.index {
		if c.Modified.Before(since) {
			break
		}
		if len(out) == limit {
			return nil, osv.ErrTooMany
		}
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeSource) Get(_ context.Context, _, id string) ([]byte, error) {
	return []byte(f.records[id]), nil
}

func (f *fakeSource) publish(id string, modified time.Time) {
	f.records[id] = record(id, modified)
	f.index = append([]osv.Change{{ID: id, Modified: modified}}, f.index...)
}

type fakeStore struct {
	advisories map[string]vuln.Advisory
	feeds      map[string]vuln.Feed
	changed    []string
}

func (f *fakeStore) Upsert(_ context.Context, as []vuln.Advisory, changed store.Changed) (int, error) {
	var ids []string
	for _, a := range as {
		if old, ok := f.advisories[a.ID]; ok && !a.Modified.After(old.Modified) {
			continue
		}
		f.advisories[a.ID] = a
		ids = append(ids, a.ID)
	}
	if changed != nil && len(ids) > 0 {
		f.changed = append(f.changed, ids...)
	}
	return len(ids), nil
}

func (f *fakeStore) Feed(_ context.Context, eco string) (vuln.Feed, bool, error) {
	feed, ok := f.feeds[eco]
	return feed, ok, nil
}

func (f *fakeStore) Succeeded(_ context.Context, eco string, wm time.Time) error {
	f.feeds[eco] = vuln.Feed{Ecosystem: eco, Watermark: wm}
	return nil
}

func (f *fakeStore) Failed(_ context.Context, eco, msg string) error {
	feed := f.feeds[eco]
	feed.LastError = msg
	f.feeds[eco] = feed
	return nil
}

func TestSync(t *testing.T) {
	t.Parallel()
	src := &fakeSource{records: map[string]string{}}
	src.publish("GHSA-1", t0)
	src.publish("MAL-1", t0.Add(time.Hour))
	st := &fakeStore{advisories: map[string]vuln.Advisory{}, feeds: map[string]vuln.Feed{}}
	var bootstrapped []string
	s := ingest.New(ingest.Options{
		Source: src, Store: st, Ecosystems: []string{"npm"}, Log: slog.New(slog.DiscardHandler),
		Changed:      func(context.Context, pgx.Tx, []string) error { return nil },
		Bootstrapped: func(_ context.Context, eco string) error { bootstrapped = append(bootstrapped, eco); return nil },
	})
	sync := func() {
		t.Helper()
		if err := s.Sync(t.Context(), jobs.Job{}); err != nil {
			t.Fatal(err)
		}
	}

	sync() // Bootstrap: the bad record is skipped, not fatal.
	if len(st.advisories) != 2 || !st.feeds["npm"].Watermark.Equal(t0.Add(time.Hour)) || len(bootstrapped) != 1 || len(st.changed) != 0 {
		t.Fatalf("after bootstrap: %d advisories, feed %+v, bootstrapped %v, changed %v", len(st.advisories), st.feeds["npm"], bootstrapped, st.changed)
	}

	src.publish("GHSA-1", t0.Add(2*time.Hour)) // Modified.
	src.publish("GHSA-2", t0.Add(3*time.Hour)) // New.
	sync()
	if src.bulks != 1 || strings.Join(slices.Sorted(slices.Values(st.changed)), ",") != "GHSA-1,GHSA-2" || !st.feeds["npm"].Watermark.Equal(t0.Add(3*time.Hour)) {
		t.Errorf("incremental: bulks %d, changed %v, feed %+v", src.bulks, st.changed, st.feeds["npm"])
	}

	src.down = true
	if err := s.Sync(t.Context(), jobs.Job{}); err == nil || !strings.Contains(st.feeds["npm"].LastError, "unreachable") {
		t.Errorf("outage: %v, feed %+v", err, st.feeds["npm"])
	}
	if len(st.advisories) != 3 {
		t.Error("an outage lost advisories")
	}
}

func TestFarBehindBootstrapsAgain(t *testing.T) {
	t.Parallel()
	src := &fakeSource{records: map[string]string{}}
	src.publish("GHSA-0", t0)
	st := &fakeStore{advisories: map[string]vuln.Advisory{}, feeds: map[string]vuln.Feed{}}
	s := ingest.New(ingest.Options{Source: src, Store: st, Ecosystems: []string{"npm"}, Log: slog.New(slog.DiscardHandler)})
	if err := s.Sync(t.Context(), jobs.Job{}); err != nil {
		t.Fatal(err)
	}
	for i := range 5001 {
		src.publish(fmt.Sprintf("MAL-%d", i), t0.Add(time.Duration(i+1)*time.Second))
	}
	if err := s.Sync(t.Context(), jobs.Job{}); err != nil {
		t.Fatal(err)
	}
	if src.bulks != 2 || len(st.advisories) != 5002 {
		t.Errorf("bulks %d, advisories %d", src.bulks, len(st.advisories))
	}
}
