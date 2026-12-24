//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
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

// TestFindings is matching end to end: installing a version a fixture
// advisory affects opens a finding; a new advisory for an installed
// package opens findings within a sync; withdrawing it resolves them.
func TestFindings(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("publishes advisories in the fixture OSV export")
	}
	npm := cases()[0]
	npm.version = "1.0.0" // AIRLOCK-FIXTURE-NPM-1 affects it; 1.1.0 fixes it.
	project := fmt.Sprintf("e2e-vuln-%d", time.Now().UnixNano())
	if _, err := install(t, npm, project+"~b1"); err != nil {
		t.Fatal(err)
	}
	c := cpClient(t)
	// ROADMAP M3's first exit criterion: the project's findings list it.
	waitFor(t, "the project's findings to list the installed vulnerable version", func() bool {
		resp, err := c.ListFindingsWithResponse(t.Context(), &gen.ListFindingsParams{Project: &project})
		if err != nil || resp.JSON200 == nil {
			return false
		}
		for _, f := range resp.JSON200.Items {
			if f.Advisory.Id == "AIRLOCK-FIXTURE-NPM-1" && f.Version == "1.0.0" && f.FixedIn != nil && *f.FixedIn == "1.1.0" {
				return true
			}
		}
		return false
	})
	adv, err := c.GetAdvisoryWithResponse(t.Context(), "AIRLOCK-FIXTURE-NPM-1")
	if err != nil || adv.JSON200 == nil {
		t.Fatalf("advisory: %v %s", err, adv.Body)
	}
	users := ""
	for _, a := range adv.JSON200.Affected {
		for _, u := range a.Users {
			users += u.Project.Path + " "
		}
	}
	if !strings.Contains(users, project) {
		t.Errorf("advisory's affected projects %q lack %s", users, project)
	}
	openFindings := func(advisory string) string {
		return psql(t, "SELECT count(*) FROM vuln.findings WHERE advisory_id = '"+advisory+"' AND package_purl = 'pkg:npm/airlock-fixture-hello' AND version = '1.0.0' AND state = 'open'")
	}

	id := fmt.Sprintf("AIRLOCK-E2E-%d", time.Now().UnixNano())
	rec := `{"id":"` + id + `","summary":"e2e","affected":[{"package":{"ecosystem":"npm","name":"airlock-fixture-hello"},` +
		`"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]}]%s}`
	publishAdvisory(t, fmt.Sprintf(rec, ""))
	waitFor(t, "a finding for the new advisory", func() bool { return openFindings(id) == "1" })
	publishAdvisory(t, fmt.Sprintf(rec, `,"withdrawn":"2026-12-23T00:00:00Z"`))
	waitFor(t, "the withdrawal to resolve it", func() bool {
		return psql(t, "SELECT count(*) FROM vuln.findings WHERE advisory_id = '"+id+"' AND state = 'resolved' AND resolved_reason = 'withdrawn'") == "1"
	})
}
