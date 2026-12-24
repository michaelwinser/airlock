//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// TestFindingsIngest: a scanner's report (osv-scanner's JSON) puts a
// finding of its source on a version in use; policy acts on it as on
// Airlock's own, webhooks announce it, and the next report, without it,
// resolves it (DESIGN §7.6).
func TestFindingsIngest(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("publishes a package to the fixture registry")
	}
	ns := time.Now().UnixNano()
	name := fmt.Sprintf("airlock-fixture-ing-%d", ns)
	purl := "pkg:npm/" + name
	path := "/npm/" + name + "/-/" + name + "-1.0.0.tgz"
	advisory := fmt.Sprintf("INT-E2E-%d", ns)
	source := "e2e-scanner"
	publishNPM(t, name, "1.0.0")
	waitOK(t, path, time.Now())
	policyName := fmt.Sprintf("e2e-ing-%d", ns)
	applyPolicy(t, policyName, `  rules:
    - name: deny-critical
      when: 'pkg.name.startsWith("airlock-fixture-ing-") && advisories.exists(a, a.severity == "critical")'
      effect: deny
      mode: enforce
`)

	c := cpClient(t)
	send := func(vulns string) gen.FindingsIngestResult {
		t.Helper()
		body := `{"results":[{"packages":[{"package":{"name":"` + name + `","version":"1.0.0","ecosystem":"npm"},"vulnerabilities":[` + vulns + `]}]}]}`
		r, err := c.IngestFindingsWithBodyWithResponse(t.Context(), &gen.IngestFindingsParams{Source: source, Format: gen.IngestFindingsParamsFormatOsv}, "application/octet-stream", bytes.NewReader([]byte(body)))
		if err != nil || r.JSON200 == nil {
			t.Fatalf("ingest: %v %s", err, r.Body)
		}
		return *r.JSON200
	}
	got := send(`{"id":"` + advisory + `","summary":"Found by the e2e scanner","database_specific":{"severity":"CRITICAL"}}`)
	if got.Versions != 1 || got.Opened != 1 || got.Resolved != 0 {
		t.Errorf("ingest %+v", got)
	}
	src := source
	list, err := c.ListFindingsWithResponse(t.Context(), &gen.ListFindingsParams{Package: &purl, Source: &src})
	if err != nil || list.JSON200 == nil || len(list.JSON200.Items) != 1 {
		t.Fatalf("findings of %s: %v %s", source, err, list.Body)
	}
	f := list.JSON200.Items[0]
	if f.Advisory.Id != advisory || f.Advisory.Severity != gen.AdvisorySummarySeverityCritical || f.Sources == nil || !slices.Equal(*f.Sources, []string{source}) {
		t.Errorf("finding %+v", f)
	}
	// Policy sees it: the version is denied, and edges refuse it.
	waitRefused(t, path, "deny-critical", time.Now())
	waitFor(t, "the finding.created webhook", func() bool { return findingWebhook(t, "finding.created", advisory) })

	// The next report no longer lists it.
	if got := send(""); got.Resolved != 1 || got.Opened != 0 {
		t.Errorf("second report %+v", got)
	}
	waitFor(t, "the finding.resolved webhook", func() bool { return findingWebhook(t, "finding.resolved", advisory) })
	waitOK(t, path, time.Now())
}

// findingWebhook finds a finding.* webhook for an advisory.
func findingWebhook(t *testing.T, typ, advisory string) bool {
	t.Helper()
	for _, r := range webhooks(t) {
		var e gen.WebhookEvent
		if json.Unmarshal(r.Body, &e) == nil && string(e.Type) == typ && e.Finding != nil && e.Finding.Advisory.Id == advisory {
			return true
		}
	}
	return false
}
