//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/test/fixtureregistry"
)

// publishAdvisory publishes an OSV record in the fixture export, which
// stamps it modified now.
func publishAdvisory(t *testing.T, record string) {
	t.Helper()
	publishAdvisoryCtx(t.Context(), t, record)
}

// publishAdvisoryCtx is publishAdvisory with a context of its own, for
// cleanups, which run after the test's context is canceled.
func publishAdvisoryCtx(ctx context.Context, t *testing.T, record string) {
	t.Helper()
	out, stderr, err := dockerCtx(ctx, time.Minute, compose("exec", "-T", "fixtureregistry", "wget", "-q", "-O", "-",
		"--header", "Content-Type: application/json", "--post-data", record, "http://127.0.0.1:8081/osv/-/advisories")...)
	if err != nil {
		t.Fatalf("publish advisory: %v: %s %s", err, out, stderr)
	}
}

// webhooks returns what the fixture receiver got: compose.fixtures.yaml
// points webhooks.url at it.
func webhooks(t *testing.T) []fixtureregistry.Received {
	t.Helper()
	out, stderr, err := docker(t, time.Minute, compose("exec", "-T", "fixtureregistry", "wget", "-q", "-O", "-", "http://127.0.0.1:8081/webhooks/")...)
	if err != nil {
		t.Fatalf("read webhooks: %v: %s %s", err, out, stderr)
	}
	var got []fixtureregistry.Received
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("webhooks %q: %v", out, err)
	}
	return got
}

// webhookFor finds the receiver's event of type typ about advisory.
func webhookFor(t *testing.T, typ, advisory string) (gen.WebhookEvent, bool) {
	t.Helper()
	for _, r := range webhooks(t) {
		var e gen.WebhookEvent
		if err := json.Unmarshal(r.Body, &e); err != nil {
			t.Fatalf("webhook body %s: %v", r.Body, err)
		}
		if r.Event == typ && string(e.Type) == typ && r.Delivery == e.Id && e.Finding != nil && e.Finding.Advisory.Id == advisory {
			return e, true
		}
	}
	return gen.WebhookEvent{}, false
}

// syncCycle is one fixture sync interval (10 s) plus matching and delivery.
const syncCycle = 25 * time.Second

// within waits up to one sync cycle for cond.
func within(t *testing.T, what string, cond func() bool) {
	const d = syncCycle
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("waited %s for %s", d, what)
		}
		time.Sleep(250 * time.Millisecond)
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
// projectFindingAndUsers checks ROADMAP M3's first exit criterion (the
// project's findings list the vulnerable version it installed) and that
// the advisory's affected projects include it.
func projectFindingAndUsers(t *testing.T, project string) {
	t.Helper()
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
}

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
	projectFindingAndUsers(t, project)
	openFindings := func(advisory string) string {
		return psql(t, "SELECT count(*) FROM vuln.findings WHERE advisory_id = '"+advisory+"' AND package_purl = 'pkg:npm/airlock-fixture-hello' AND version = '1.0.0' AND state = 'open'")
	}

	id := fmt.Sprintf("AIRLOCK-E2E-%d", time.Now().UnixNano())
	rec := `{"id":"` + id + `","summary":"e2e","affected":[{"package":{"ecosystem":"npm","name":"airlock-fixture-hello"},` +
		`"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]}]%s}`
	// ROADMAP M3's second exit criterion: a fixture advisory gives a
	// finding and a webhook within one sync cycle.
	publishAdvisory(t, fmt.Sprintf(rec, ""))
	within(t, "a finding and a finding.created webhook for the new advisory", func() bool {
		_, sent := webhookFor(t, "finding.created", id)
		return openFindings(id) == "1" && sent
	})
	created, _ := webhookFor(t, "finding.created", id)
	if f := created.Finding; f.State != "open" || f.Purl != "pkg:npm/airlock-fixture-hello" || f.Version != "1.0.0" || f.FixedIn == nil || *f.FixedIn != "1.1.0" {
		t.Errorf("finding.created says %+v", f)
	}
	// The third: withdrawing it resolves the finding, and says so.
	publishAdvisory(t, fmt.Sprintf(rec, `,"withdrawn":"2026-12-23T00:00:00Z"`))
	within(t, "the withdrawal to resolve it, with a finding.resolved webhook", func() bool {
		_, sent := webhookFor(t, "finding.resolved", id)
		return sent && psql(t, "SELECT count(*) FROM vuln.findings WHERE advisory_id = '"+id+"' AND state = 'resolved' AND resolved_reason = 'withdrawn'") == "1"
	})
	resolved, _ := webhookFor(t, "finding.resolved", id)
	if f := resolved.Finding; f.Id != created.Finding.Id || f.ResolvedReason == nil || *f.ResolvedReason != "withdrawn" || f.Advisory.WithdrawnAt == nil {
		t.Errorf("finding.resolved says %+v", f)
	}
}

// TestAliasedAdvisories: two advisories of one vulnerability (they share
// a CVE alias) are one finding, sent once, found by the CVE, and resolved
// once when both are withdrawn.
func TestAliasedAdvisories(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("publishes advisories in the fixture OSV export")
	}
	npm := cases()[0]
	npm.version = "1.0.0"
	n := time.Now().UnixNano()
	project := fmt.Sprintf("e2e-alias-%d", n)
	if _, err := install(t, npm, project+"~b1"); err != nil {
		t.Fatal(err)
	}
	a, b, cve := fmt.Sprintf("AIRLOCK-E2E-A-%d", n), fmt.Sprintf("AIRLOCK-E2E-B-%d", n), fmt.Sprintf("CVE-2099-%d", n%1_000_000)
	rec := func(id, withdrawn string) string {
		return `{"id":"` + id + `","summary":"e2e alias","aliases":["` + cve + `"],"affected":[{"package":{"ecosystem":"npm","name":"airlock-fixture-hello"},` +
			`"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]}]` + withdrawn + `}`
	}
	publishAdvisory(t, rec(a, ""))
	publishAdvisory(t, rec(b, ""))
	c := cpClient(t)
	var found gen.Finding
	within(t, "one finding for both advisories", func() bool {
		resp, err := c.ListFindingsWithResponse(t.Context(), &gen.ListFindingsParams{Project: &project})
		if err != nil || resp.JSON200 == nil {
			return false
		}
		n := 0
		for _, f := range resp.JSON200.Items {
			if f.Advisory.Id == a || f.Advisory.Id == b {
				found, n = f, n+1
			}
		}
		return n == 1 && strings.Contains(strings.Join(found.AlsoKnownAs, " "), cve) &&
			(slices.Contains(found.AlsoKnownAs, a) || slices.Contains(found.AlsoKnownAs, b))
	})
	if found.Advisory.Id != a { // Equally severe: the lower ID.
		t.Errorf("finding shows %s, want %s", found.Advisory.Id, a)
	}
	if got := sentFor(t, "finding.created", a, b); got != 1 {
		t.Errorf("%d finding.created webhooks, want 1", got)
	}
	adv, err := c.GetAdvisoryWithResponse(t.Context(), cve)
	if err != nil || adv.JSON200 == nil || len(adv.JSON200.Affected) != 1 || adv.JSON200.Affected[0].Finding.Id != found.Id {
		t.Fatalf("advisory %s: %v %s", cve, err, adv.Body)
	}

	publishAdvisory(t, rec(a, `,"withdrawn":"2026-12-23T00:00:00Z"`))
	publishAdvisory(t, rec(b, `,"withdrawn":"2026-12-23T00:00:00Z"`))
	within(t, "one finding.resolved once both are withdrawn", func() bool { return sentFor(t, "finding.resolved", a, b) == 1 })
	if got := sentFor(t, "finding.created", a, b); got != 1 {
		t.Errorf("after withdrawal: %d finding.created webhooks, want 1", got)
	}
}

// sentFor counts the receiver's events of type typ about any of advisories.
func sentFor(t *testing.T, typ string, advisories ...string) int {
	t.Helper()
	n := 0
	for _, r := range webhooks(t) {
		var e gen.WebhookEvent
		if err := json.Unmarshal(r.Body, &e); err != nil {
			t.Fatalf("webhook body %s: %v", r.Body, err)
		}
		if string(e.Type) == typ && e.Finding != nil && slices.Contains(advisories, e.Finding.Advisory.Id) {
			n++
		}
	}
	return n
}
