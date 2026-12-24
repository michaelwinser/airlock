//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// publishAdvisory publishes an OSV record in the fixture export, which
// stamps it modified now.
func publishAdvisory(t *testing.T, record string) {
	t.Helper()
	out, stderr, err := docker(t, time.Minute, compose("exec", "-T", "fixtureregistry", "wget", "-q", "-O", "-",
		"--header", "Content-Type: application/json", "--post-data", record, "http://127.0.0.1:8081/osv/-/advisories")...)
	if err != nil {
		t.Fatalf("publish advisory: %v: %s %s", err, out, stderr)
	}
}

// TestAdvisoriesSync is ROADMAP M3's ingest: every feed bootstraps, a new
// advisory arrives within a sync interval (10 s in the fixtures stack),
// and a withdrawal replaces it, keeping the earlier version.
func TestAdvisoriesSync(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("publishes advisories in the fixture OSV export")
	}
	c := cpClient(t)
	waitFor(t, "every feed to sync", func() bool {
		resp, err := c.GetStatusWithResponse(t.Context())
		if err != nil || resp.JSON200 == nil || resp.JSON200.Vuln == nil || len(resp.JSON200.Vuln.Feeds) != 5 {
			return false
		}
		for _, f := range resp.JSON200.Vuln.Feeds {
			if f.SyncedAt == nil || f.LastError != nil {
				return false
			}
		}
		return resp.JSON200.Vuln.Advisories >= 5
	})

	id := fmt.Sprintf("AIRLOCK-E2E-%d", time.Now().UnixNano())
	rec := `{"id":"` + id + `","summary":"e2e","affected":[{"package":{"ecosystem":"crates.io","name":"airlock-fixture-hello"}}]%s}`
	publishAdvisory(t, fmt.Sprintf(rec, ""))
	waitFor(t, "the advisory to be ingested", func() bool {
		return psql(t, "SELECT count(*) FROM vuln.advisories WHERE id = '"+id+"' AND withdrawn IS NULL") == "1"
	})
	if got := psql(t, "SELECT package_purl FROM vuln.advisory_packages WHERE advisory_id = '"+id+"'"); got != "pkg:cargo/airlock-fixture-hello" {
		t.Errorf("advisory packages %q", got)
	}

	publishAdvisory(t, fmt.Sprintf(rec, `,"withdrawn":"2026-12-23T00:00:00Z"`))
	waitFor(t, "the withdrawal to be ingested", func() bool {
		return psql(t, "SELECT count(*) FROM vuln.advisories WHERE id = '"+id+"' AND withdrawn IS NOT NULL") == "1"
	})
	if got := psql(t, "SELECT count(*) FROM vuln.advisory_history WHERE advisory_id = '"+id+"'"); !strings.HasPrefix(got, "1") {
		t.Errorf("history rows %q, want the version before the withdrawal", got)
	}
}
