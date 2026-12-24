//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestControlPlaneOutage is M2's second exit criterion: with airlock-cp
// stopped, cached installs still succeed; once it is back, every fetch
// made meanwhile is in the ledger, and none twice, and the status
// endpoint shows the edge delivering again.
func TestControlPlaneOutage(t *testing.T) {
	path := cachedTarball(t)
	project := fmt.Sprintf("e2e-outage-%d", time.Now().UnixNano())
	const builds = 5

	if _, stderr, err := docker(t, 2*time.Minute, compose("stop", "cp")...); err != nil {
		t.Fatalf("stop cp: %v: %s", err, stderr)
	}
	t.Cleanup(func() { // Whatever happens, leave the stack up.
		if _, stderr, err := dockerCtx(context.Background(), 2*time.Minute, compose("start", "cp")...); err != nil {
			t.Errorf("start cp: %v: %s", err, stderr)
		}
	})
	failures := edgeMetric(t, "airlock_edge_ship_failures_total")
	for i := 1; i <= builds; i++ {
		timedGet(t, edgeClient(t), edgeURL()+path, fmt.Sprintf("Bearer %s~b%d", project, i)) // Fails the test unless 200.
	}
	deadline := time.Now().Add(30 * time.Second)
	for edgeMetric(t, "airlock_edge_ship_failures_total") <= failures {
		if time.Now().After(deadline) {
			t.Fatal("the edge never failed to ship while the control plane was down")
		}
		time.Sleep(200 * time.Millisecond)
	}
	waitHeld(t)

	startCP(t)
	c := cpClient(t)
	deadline = time.Now().Add(ledgerDeadline + 30*time.Second) // The shipper's backoff is at most 30 s.
	for i := 1; i <= builds; i++ {
		ref := fmt.Sprintf("%s~b%d", project, i)
		for {
			resp, err := c.GetBuildWithResponse(t.Context(), ref)
			if err == nil && resp.JSON200 != nil && resp.JSON200.Versions == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("build %s is not in the ledger after the outage (%v, status %d)", ref, err, resp.StatusCode())
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	if got := psql(t, "SELECT count(*) FROM ledger.usage_events WHERE identity LIKE '"+project+"~%'"); got != fmt.Sprint(builds) {
		t.Errorf("%s events recorded for %d fetches, want exactly %d", got, builds, builds)
	}
	checkEdgeStatus(t, "dev-edge")
}

// checkEdgeStatus: the status endpoint lists the edge, and says it
// delivered events in the last two minutes (last use is kept to the
// minute).
func checkEdgeStatus(t *testing.T, name string) {
	t.Helper()
	resp, err := cpClient(t).GetStatusWithResponse(t.Context())
	if err != nil || resp.JSON200 == nil || resp.JSON200.Edges == nil {
		t.Fatalf("status: %v %s", err, resp.Body)
	}
	for _, e := range *resp.JSON200.Edges {
		if e.Name == name {
			if e.LastSeenAt == nil || time.Since(*e.LastSeenAt) > 2*time.Minute {
				t.Errorf("status: edge %s last delivered at %v, want within two minutes", name, e.LastSeenAt)
			}
			return
		}
	}
	t.Errorf("status lists no edge %s: %s", name, resp.Body)
}

// startCP starts airlock-cp and waits until its API answers.
func startCP(t *testing.T) {
	t.Helper()
	if _, stderr, err := docker(t, 2*time.Minute, compose("start", "cp")...); err != nil {
		t.Fatalf("start cp: %v: %s", err, stderr)
	}
	deadline := time.Now().Add(time.Minute)
	for {
		resp, err := cpClient(t).GetStatusWithResponse(t.Context())
		if err == nil && resp.JSON200 != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("cp did not come back: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// waitHeld waits for the edge's spool to hold a segment: the gauge can
// trail the first failed send by a moment.
func waitHeld(t *testing.T) {
	t.Helper()
	held := time.Now().Add(10 * time.Second)
	for n := edgeMetric(t, "airlock_edge_spool_segments"); n < 1; n = edgeMetric(t, "airlock_edge_spool_segments") {
		if time.Now().After(held) {
			t.Fatalf("%v spool segments during the outage, want the events held", n)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
