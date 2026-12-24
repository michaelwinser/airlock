//go:build integration

package store_test

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/store"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

func from(gen *id.ULID, identity, ip string, offset int) ledger.Event {
	e := artifact(gen, identity, t0.Add(time.Duration(offset)*time.Second))
	e.SourceIP = netip.MustParseAddr(ip)
	return e
}

func TestNetworkAnomalies(t *testing.T) {
	s, _, edge, gen := newStore(t)
	ctx := t.Context()
	ingest := func(events ...ledger.Event) ledger.Result {
		t.Helper()
		res, err := s.Ingest(ctx, edge, events)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// A project's first network is its baseline; another address in the
	// same /24 is the same network; anonymous events are no project's.
	if res := ingest(from(gen, "team-a/api~b1", "10.0.0.7", 0), from(gen, "team-a/api~b1", "10.0.0.99", 1),
		from(gen, "", "192.0.2.1", 2)); res.Anomalies != 0 {
		t.Errorf("baseline: %d anomalies, want 0", res.Anomalies)
	}
	// A new network for team-a, and a new project seen from two networks
	// at once: its earlier one is the baseline. Metadata counts too.
	meta := from(gen, "team-a/api~b2", "192.0.2.5", 10)
	meta.Kind, meta.Version, meta.Filename = "metadata", "", ""
	second := []ledger.Event{meta, from(gen, "team-b/web", "203.0.113.9", 12), from(gen, "team-b/web", "198.51.100.1", 11)}
	if res := ingest(second...); res.Anomalies != 2 {
		t.Errorf("new networks: %d anomalies, want 2", res.Anomalies)
	}
	if res := ingest(second...); res.Anomalies != 0 || res.Duplicates != 3 {
		t.Errorf("redelivery: %+v, want no anomalies and 3 duplicates", res)
	}
	// IPv6 is counted by /64, and IPv4-mapped addresses as IPv4.
	if res := ingest(from(gen, "team-a/api", "2001:db8:1:2::1", 20), from(gen, "team-a/api", "2001:db8:1:2:ffff::9", 21),
		from(gen, "team-a/api", "::ffff:192.0.2.200", 22)); res.Anomalies != 1 {
		t.Errorf("IPv6: %d anomalies, want 1", res.Anomalies)
	}

	all, next, err := s.Anomalies(ctx, "", ledger.Page{})
	if err != nil || next != "" {
		t.Fatalf("anomalies: next %q, %v", next, err)
	}
	type flag struct{ Project, Network, IP, Identity string }
	var got []flag
	for _, a := range all {
		if a.Kind != ledger.AnomalyNewNetwork || a.DetectedAt.IsZero() {
			t.Errorf("anomaly %+v", a)
		}
		got = append(got, flag{a.Project, a.Network.String(), a.SourceIP.String(), a.Identity})
	}
	want := []flag{ // Detected at the same instant (a fixed clock): ordered by ID, newest first.
		{"team-a/api", "2001:db8:1:2::/64", "2001:db8:1:2::1", "team-a/api"},
		{"team-b/web", "203.0.113.0/24", "203.0.113.9", "team-b/web"},
		{"team-a/api", "192.0.2.0/24", "192.0.2.5", "team-a/api~b2"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("anomalies (-want +got):\n%s", diff)
	}

	// One project's, a page at a time.
	if diff := cmp.Diff([]string{"2001:db8:1:2::/64", "192.0.2.0/24"}, anomalyPages(t, s, all[0].ProjectID)); diff != "" {
		t.Errorf("team-a's anomalies by page (-want +got):\n%s", diff)
	}
	if _, _, err := s.Anomalies(ctx, "", ledger.Page{Cursor: "junk"}); err == nil {
		t.Error("a bad cursor was accepted")
	}
}

// TestNetworkAnomaliesConcurrent: batches racing to record a new
// project's networks agree on one baseline.
func TestNetworkAnomaliesConcurrent(t *testing.T) {
	s, _, edge, gen := newStore(t)
	const n = 8
	var wg sync.WaitGroup
	results := make([]ledger.Result, n)
	errs := make([]error, n)
	for i := range n {
		e := from(gen, "team-c/race", fmt.Sprintf("10.%d.0.1", i), i)
		wg.Go(func() { results[i], errs[i] = s.Ingest(t.Context(), edge, []ledger.Event{e}) })
	}
	wg.Wait()
	total := 0
	for i := range n {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		total += results[i].Anomalies
	}
	if total != n-1 {
		t.Errorf("%d anomalies from %d networks of a new project, want %d", total, n, n-1)
	}
}

// anomalyPages lists a project's anomalies' networks, one page at a time.
func anomalyPages(t *testing.T, s *store.Store, projectID string) []string {
	t.Helper()
	var out []string
	cursor := ""
	for range 3 {
		page, next, err := s.Anomalies(t.Context(), projectID, ledger.Page{Limit: 1, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range page {
			out = append(out, a.Network.String())
		}
		if cursor = next; cursor == "" {
			break
		}
	}
	return out
}
