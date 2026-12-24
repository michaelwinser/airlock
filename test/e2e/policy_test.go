//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// policyDeadline is ROADMAP M4's: a new MAL- advisory refuses the
// version within 60 s.
const policyDeadline = 60 * time.Second

// fixture1 is a day-one fixture package's 1.1.0 and 1.0.0 downloads.
type fixture1 struct {
	ecosystem, osv, name string
	newer, older         string // download paths
}

func fixtures(t *testing.T) []fixture1 {
	t.Helper()
	const n = "airlock-fixture-hello"
	return []fixture1{
		{"npm", "npm", n, "/npm/" + n + "/-/" + n + "-1.1.0.tgz", "/npm/" + n + "/-/" + n + "-1.0.0.tgz"},
		{"pypi", "PyPI", n, pypiPath(t, "1.1.0"), pypiPath(t, "1.0.0")},
		{"golang", "Go", "fixtures.airlock.test/hello", "/go/fixtures.airlock.test/hello/@v/v1.1.0.zip", "/go/fixtures.airlock.test/hello/@v/v1.0.0.zip"},
		{"cargo", "crates.io", n, "/cargo/crates/" + n + "/1.1.0/download", "/cargo/crates/" + n + "/1.0.0/download"},
		{"gem", "RubyGems", n, "/gem/gems/" + n + "-1.1.0.gem", "/gem/gems/" + n + "-1.0.0.gem"},
	}
}

var wheelHref = regexp.MustCompile(`href="https?://[^/"]+(/pypi/packages/[^"#]+)`)

// pypiPath is a fixture wheel's download path, from the simple index.
func pypiPath(t *testing.T, version string) string {
	t.Helper()
	body := fetchBody(t, "/pypi/simple/airlock-fixture-hello/", "e2e/policy")
	for _, m := range wheelHref.FindAllStringSubmatch(body, -1) {
		if strings.Contains(m[1], "-"+version+"-") {
			return m[1]
		}
	}
	t.Fatalf("no %s wheel in the simple index:\n%s", version, body)
	return ""
}

// applyPolicy applies a policy document, deleting it when the test ends.
func applyPolicy(t *testing.T, name, spec string) {
	t.Helper()
	c := cpClient(t)
	src := "apiVersion: airlock/v1\nkind: Policy\nmetadata:\n  name: " + name + "\nspec:\n" + spec
	r, err := c.ApplyPolicyWithResponse(t.Context(), name, gen.PolicyApply{Source: src})
	if err != nil || r.JSON200 == nil {
		t.Fatalf("apply policy %s: %v %s", name, err, r.Body)
	}
	t.Cleanup(func() { deletePolicy(t, c, name) })
}

// deletePolicy deletes a policy and waits for the edge to hold a snapshot
// without it, so the next test does not run under it (a cooldown would
// hide the fixtures' newer versions). It runs in cleanups, whose test
// context is done.
func deletePolicy(t *testing.T, c *gen.ClientWithResponses, name string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	r, err := c.DeletePolicyWithResponse(ctx, name)
	switch {
	case err != nil || (r.StatusCode() >= 300 && r.StatusCode() != 404):
		t.Errorf("delete policy %s: %v", name, err)
		return
	case r.StatusCode() == 404: // The test deleted it itself.
		return
	}
	// The snapshot revision need not change (if the edge never saw the
	// policy, it changes nothing), but the second poll that succeeds from
	// now started after the deletion, so the edge then has it.
	before, err := edgePolls(ctx)
	for err == nil {
		var now float64
		if now, err = edgePolls(ctx); err == nil && now >= before+2 {
			return
		}
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	t.Errorf("the edge did not poll for a snapshot without policy %s: %v", name, err)
}

// edgePolls is how many snapshot polls the edge has made that succeeded.
func edgePolls(ctx context.Context) (float64, error) {
	var sum float64
	for _, result := range []string{"updated", "unchanged"} {
		v, err := edgeMetricCtx(ctx, `airlock_edge_snapshot_polls_total{result="`+result+`"}`)
		if err != nil {
			return 0, err
		}
		sum += v
	}
	return sum, nil
}

// advisory publishes an OSV record naming one version of each fixture.
func advisory(t *testing.T, id, version string, fs []fixture1, withdrawn bool) {
	t.Helper()
	advisoryCtx(t.Context(), t, id, version, fs, withdrawn)
}

func advisoryCtx(ctx context.Context, t *testing.T, id, version string, fs []fixture1, withdrawn bool) {
	t.Helper()
	var affected []string
	for _, f := range fs {
		v := version
		if f.ecosystem == "golang" {
			v = "v" + version
		}
		affected = append(affected, fmt.Sprintf(`{"package":{"ecosystem":%q,"name":%q},"versions":[%q]}`, f.osv, f.name, v))
	}
	w := ""
	if withdrawn {
		w = `,"withdrawn":"2026-12-24T00:00:00Z"`
	}
	publishAdvisoryCtx(ctx, t, `{"id":"`+id+`","summary":"e2e","affected":[`+strings.Join(affected, ",")+`]`+w+`}`)
}

// TestMalwareIsRefused is ROADMAP M4's main exit criterion, in all five
// ecosystems: within 60 s of a MAL- advisory, its version is refused with
// a 403 naming the advisory and the decision; npm, PyPI and Cargo resolve
// to the previous version; a monitor rule's match refuses nothing but is
// recorded as the shadow decision; and withdrawing the advisory restores
// access.
func TestMalwareIsRefused(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("publishes advisories in the fixture OSV export")
	}
	ns := time.Now().UnixNano()
	mal, shadow := fmt.Sprintf("MAL-E2E-%d", ns), fmt.Sprintf("AIRLOCK-E2E-SHADOW-%d", ns)
	fs := fixtures(t)
	for _, f := range fs { // Cached and in the catalog, so they have decisions.
		for _, p := range []string{f.newer, f.older} {
			if code := fetch(t, p, "e2e/policy~warm"); code != 200 {
				t.Fatalf("%s: %d before any policy", p, code)
			}
		}
	}
	applyPolicy(t, fmt.Sprintf("e2e-malware-%d", ns), `  rules:
    - name: deny-malware
      when: 'advisories.exists(a, a.id == "`+mal+`")'
      effect: deny
      mode: enforce
    - name: watch
      when: 'advisories.exists(a, a.id == "`+shadow+`")'
      effect: deny
      mode: monitor
`)
	t.Cleanup(func() { advisoryCtx(context.Background(), t, shadow, "1.0.0", fs, true) })
	advisory(t, shadow, "1.0.0", fs, false)
	start := time.Now()
	advisory(t, mal, "1.1.0", fs, false)
	refused := false
	t.Cleanup(func() {
		if refused {
			advisoryCtx(context.Background(), t, mal, "1.1.0", fs, true)
		}
	})
	for _, f := range fs {
		waitRefused(t, f.newer, mal, start)
	}
	refused = true
	t.Logf("all five refused %s after the advisory", time.Since(start).Round(time.Second))

	checkWhy(t, "pkg:npm/airlock-fixture-hello@1.1.0", mal)
	t.Run("resolvers", func(t *testing.T) { resolvePrevious(t, ns) })
	checkShadow(t, fs, shadow)

	start = time.Now()
	advisory(t, mal, "1.1.0", fs, true)
	refused = false
	for _, f := range fs {
		waitOK(t, f.newer, start)
	}
	t.Logf("all five served again %s after the withdrawal", time.Since(start).Round(time.Second))
}

// waitRefused waits for path to be refused with a reason naming the
// advisory and the decision.
func waitRefused(t *testing.T, path, advisory string, start time.Time) {
	t.Helper()
	for {
		code, body := fetchWith(t, path, "e2e/policy~b1")
		if code == 403 && strings.Contains(body, advisory) && strings.Contains(body, "decision d_") && strings.Contains(body, "airlockctl why") {
			return
		}
		if time.Since(start) > policyDeadline {
			t.Fatalf("%s: %d %q %s after the advisory; want 403 naming %s and the decision", path, code, body, time.Since(start).Round(time.Second), advisory)
		}
		time.Sleep(time.Second)
	}
}

// waitOK polls path until it answers 200.
func waitOK(t *testing.T, path string, start time.Time) {
	t.Helper()
	for {
		code, body := fetchWith(t, path, "e2e/policy~b2")
		if code == 200 {
			return
		}
		if time.Since(start) > policyDeadline {
			t.Fatalf("%s: %d %q after %s; want 200", path, code, body, time.Since(start).Round(time.Second))
		}
		time.Sleep(time.Second)
	}
}

// resolvePrevious: npm, PyPI and Cargo, asked for any 1.x, install 1.0.0
// while 1.1.0 is denied (Go and RubyGems list it and refuse the download:
// docs/ecosystems.md).
func resolvePrevious(t *testing.T, ns int64) {
	for _, c := range []struct{ client, version string }{{"npm", "1"}, {"pypi", "1.*"}, {"cargo", "1"}} {
		t.Run(c.client, func(t *testing.T) {
			t.Parallel()
			got, err := install(t, installCase{client: c.client, pkg: "airlock-fixture-hello", version: c.version}, fmt.Sprintf("e2e/policy~r%d", ns))
			t.Logf("%s %s installed %q", c.client, c.version, got)
			if err != nil || got != "1.0.0" {
				t.Errorf("%s %s installed %q, %v; want 1.0.0", c.client, c.version, got, err)
			}
		})
	}
}

// checkShadow: the monitor rule refuses nothing, and the decision records
// what it would have done.
func checkShadow(t *testing.T, fs []fixture1, shadow string) {
	t.Helper()
	c := cpClient(t)
	for _, f := range fs {
		if code := fetch(t, f.older, "e2e/policy~b3"); code != 200 {
			t.Errorf("%s: %d; a monitor rule must never refuse", f.older, code)
		}
	}
	purl := "pkg:npm/airlock-fixture-hello@1.0.0"
	waitFor(t, "the shadow decision on "+purl, func() bool {
		r, err := c.GetPackageDecisionWithResponse(t.Context(), purl)
		if err != nil || r.JSON200 == nil {
			return false
		}
		d := r.JSON200.Decision
		for _, m := range d.Matches {
			if string(d.State) == "allowed" && string(d.ShadowState) == "denied" && string(m.Mode) == "monitor" && len(m.Evidence) == 1 && m.Evidence[0] == shadow {
				return true
			}
		}
		return false
	})
}

// TestCooldown: an age rule hides versions younger than its age in all
// five ecosystems' metadata, and refuses their downloads, so clients
// resolve to an older version; deleting the policy lifts it. The
// fixtures' 1.1.0 is a day old.
func TestCooldown(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("relies on the fixture versions' ages")
	}
	fs := fixtures(t) // Before the rule: PyPI's index will hide 1.1.0.
	metadata := map[string]string{
		"npm": "/npm/airlock-fixture-hello", "pypi": "/pypi/simple/airlock-fixture-hello/",
		"cargo": "/cargo/ai/rl/airlock-fixture-hello", "golang": "/go/fixtures.airlock.test/hello/@v/list",
		"gem": "/gem/info/airlock-fixture-hello",
	}
	name := fmt.Sprintf("e2e-cooldown-%d", time.Now().UnixNano())
	start := time.Now()
	applyPolicy(t, name, `  rules:
    - name: cooldown
      when: 'true'
      effect: require
      require: { age: 48h }
      mode: enforce
`)
	for _, f := range fs {
		// npm, Cargo and RubyGems answer 404, the version being gone from
		// their metadata; Go answers 403 "version is in cooldown". The
		// engine still serves a cached PyPI file by its URL, so for PyPI
		// only the index is checked (docs/ecosystems.md).
		if f.ecosystem != "pypi" {
			waitNot(t, f.newer, 200, start)
		}
		body := waitMetadata(t, metadata[f.ecosystem], start)
		if strings.Contains(body, "1.1.0") || !strings.Contains(body, "1.0.0") {
			t.Errorf("%s metadata in cooldown lists 1.1.0, or not 1.0.0:\n%s", f.ecosystem, body)
		}
	}
	if !strings.Contains(fetchBody(t, "/go/fixtures.airlock.test/hello/@latest", "e2e/policy"), `"v1.0.0"`) {
		t.Error("go @latest in cooldown: want v1.0.0")
	}
	if r, err := cpClient(t).DeletePolicyWithResponse(t.Context(), name); err != nil || r.StatusCode() >= 300 {
		t.Fatalf("delete: %v", err)
	}
	for _, f := range fs {
		waitOK(t, f.newer, time.Now())
	}
}

// TestFailClosed is ROADMAP M4's outage criterion: with the control plane
// down for longer than snapshot.stale_after (20 s in the fixtures stack),
// a policy that fails closed refuses versions not yet cached, saying why,
// and cached allowed versions keep working.
func TestFailClosed(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("uses the fixture registry's uncached package")
	}
	const uncached = "/npm/airlock-fixture-uncached/-/airlock-fixture-uncached-1.0.0.tgz"
	cached := "/npm/airlock-fixture-hello/-/airlock-fixture-hello-1.0.0.tgz"
	if code := fetch(t, cached, "e2e/policy~warm"); code != 200 {
		t.Fatalf("%s: %d", cached, code)
	}
	applyPolicy(t, fmt.Sprintf("e2e-closed-%d", time.Now().UnixNano()), `  failMode: closed
  rules:
    - name: nothing
      when: 'false'
      effect: deny
      mode: enforce
`)
	waitFor(t, "the edge to hold the policy", func() bool { return edgeMetric(t, "airlock_edge_policy_rules") >= 1 })

	if _, stderr, err := docker(t, 2*time.Minute, compose("stop", "cp")...); err != nil {
		t.Fatalf("stop cp: %v: %s", err, stderr)
	}
	t.Cleanup(func() {
		if _, stderr, err := dockerCtx(context.Background(), 2*time.Minute, compose("start", "cp")...); err != nil {
			t.Errorf("start cp: %v: %s", err, stderr)
		}
	})
	// Fetching before then would admit it, and the engine would cache it.
	stopped := time.Now()
	waitFor(t, "the snapshot to go stale", func() bool {
		return edgeMetric(t, "airlock_edge_snapshot_contact_age_seconds") > staleAfter.Seconds()+1
	})
	code, body := fetchWith(t, uncached, "e2e/policy~outage")
	if code != 403 || !strings.Contains(body, "control plane has not answered") {
		t.Fatalf("%s %s after the control plane stopped: %d %q; want refused (fail closed)", uncached, time.Since(stopped).Round(time.Second), code, body)
	}
	t.Logf("refused %s after the control plane stopped: %s", time.Since(stopped).Round(time.Second), body)
	if code := fetch(t, cached, "e2e/policy~outage"); code != 200 {
		t.Errorf("cached allowed %s: %d during the outage; want 200", cached, code)
	}
	startCP(t)
}

// staleAfter is the fixtures stack's snapshot.stale_after.
const staleAfter = 20 * time.Second

// checkWhy: airlockctl why's answer names the enforce rule, its evidence
// and the snapshot revision edges enforce the denial from.
func checkWhy(t *testing.T, purl, advisory string) {
	t.Helper()
	r, err := cpClient(t).GetPackageWhyWithResponse(t.Context(), purl)
	if err != nil || r.JSON200 == nil {
		t.Fatalf("why %s: %v %s", purl, err, r.Body)
	}
	w := r.JSON200
	if w.Decision == nil || string(w.Decision.State) != "denied" || w.Snapshot == nil || w.Snapshot.Revision == 0 || len(w.History) == 0 {
		t.Fatalf("why %s: %s", purl, r.Body)
	}
	for _, m := range w.Decision.Matches {
		if string(m.Mode) == "enforce" && len(m.Evidence) == 1 && m.Evidence[0] == advisory {
			return
		}
	}
	t.Errorf("why %s names no enforce match on %s: %s", purl, advisory, r.Body)
}

// TestAdmissionIsRecorded: a version refused at admission, which no
// client has fetched before, gets a decision on the control plane from
// the edge's admission notice, so airlockctl why explains it.
func TestAdmissionIsRecorded(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("uses the fixture registry's unseen package")
	}
	// Its own package: fetched with the rule in force, it is never cached
	// (a first fetch without the rule would cache it for good).
	const path = "/npm/airlock-fixture-unseen/-/airlock-fixture-unseen-1.0.0.tgz"
	const purl = "pkg:npm/airlock-fixture-unseen@1.0.0"
	const revision = "airlock_edge_snapshot_revision"
	before := edgeMetric(t, revision)
	applyPolicy(t, fmt.Sprintf("e2e-admission-%d", time.Now().UnixNano()), `  rules:
    - name: deny-unseen
      when: 'pkg.name == "airlock-fixture-unseen"'
      effect: deny
      mode: enforce
`)
	waitFor(t, "the edge to hold the policy", func() bool {
		return edgeMetric(t, revision) > before && edgeMetric(t, "airlock_edge_policy_rules") >= 1
	})
	code, body := fetchWith(t, path, "e2e/policy~adm")
	if code != 403 || !strings.Contains(body, "deny-unseen") {
		t.Fatalf("%s: %d %q; want refused at admission by the rule", path, code, body)
	}
	c := cpClient(t)
	waitFor(t, "the control plane to decide "+purl, func() bool {
		r, err := c.GetPackageWhyWithResponse(t.Context(), purl)
		return err == nil && r.JSON200 != nil && r.JSON200.Decision != nil && string(r.JSON200.Decision.State) == "denied"
	})
	// From then on the engine's denylist refuses it, naming the decision.
	waitRefused(t, path, "deny-unseen", time.Now())
}

// waitNot polls path until it answers other than code.
func waitNot(t *testing.T, path string, code int, start time.Time) {
	t.Helper()
	for {
		got, body := fetchWith(t, path, "e2e/policy~b2")
		if got != code {
			return
		}
		if time.Since(start) > policyDeadline {
			t.Fatalf("%s: still %d %q after %s", path, got, body, time.Since(start).Round(time.Second))
		}
		time.Sleep(time.Second)
	}
}

// waitMetadata polls path until it no longer lists 1.1.0, returning it.
func waitMetadata(t *testing.T, path string, start time.Time) string {
	t.Helper()
	for {
		body := fetchBody(t, path, "e2e/policy")
		if !strings.Contains(body, "1.1.0") || time.Since(start) > policyDeadline {
			return body
		}
		time.Sleep(time.Second)
	}
}
