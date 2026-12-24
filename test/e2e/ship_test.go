//go:build e2e

package e2e

import (
	"bufio"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func edgeAdminURL() string { return "http://127.0.0.1:" + envOr("AIRLOCK_ADMIN_PORT", "9090") }

// edgeMetric returns a sample's value from the edge's /metrics, or 0.
func edgeMetric(t *testing.T, sample string) float64 {
	t.Helper()
	resp := get(t, http.DefaultClient, edgeAdminURL()+"/metrics", "")
	defer func() { _ = resp.Body.Close() }() // Read-only.
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), sample+" "); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatalf("metric %s: %v", sample, err)
			}
			return f
		}
	}
	return 0
}

// TestUsageIsShipped: an artifact fetch becomes an event the control
// plane accepts, within seconds, and the spool empties.
func TestUsageIsShipped(t *testing.T) {
	const shipped = `airlock_edge_events_total{result="shipped"}`
	path := cachedTarball(t)
	before := edgeMetric(t, shipped)
	timedGet(t, edgeClient(t), edgeURL()+path, "Bearer e2e/ship~run-1")
	deadline := time.Now().Add(30 * time.Second)
	for edgeMetric(t, shipped) <= before {
		if time.Now().After(deadline) {
			t.Fatalf("no event shipped within 30 s (%s stayed %v)", shipped, before)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if n := edgeMetric(t, "airlock_edge_spool_segments"); n != 0 {
		t.Errorf("%v spool segments left, want 0", n)
	}
	if n := edgeMetric(t, `airlock_edge_events_total{result="dropped"}`); n != 0 {
		t.Errorf("%v events dropped", n)
	}
}
