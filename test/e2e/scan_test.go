//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/test/fixtureregistry"
)

// TestScannerBlocksFirstFetch (ROADMAP M7 exit): the fixture scanner,
// which admission calls on every first fetch, refuses a malicious
// artifact with its reason and a next step; the verdict is evidence in
// airlockctl why (GET /v1/packages/{purl}/why) and a scan.verdict
// webhook; a clean artifact passes, and its pass is recorded too
// (DESIGN §7.6).
func TestScannerBlocksFirstFetch(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("uses the fixture scanner")
	}
	ns := time.Now().UnixNano()
	bad, good := fmt.Sprintf("airlock-fixture-mal-%d", ns), fmt.Sprintf("airlock-fixture-clean-%d", ns)
	publishNPM(t, bad, "1.0.0")
	publishNPM(t, good, "1.0.0")
	path := func(n string) string { return "/npm/" + n + "/-/" + n + "-1.0.0.tgz" }

	code, body := fetchWith(t, path(bad), "e2e/scan~b1")
	if code != 403 || !strings.Contains(body, "scanner fixture-scanner refused pkg:npm/"+bad+"@1.0.0: Fixture.Malware FOUND") ||
		!strings.Contains(body, "airlockctl why pkg:npm/"+bad+"@1.0.0") {
		t.Fatalf("malicious first fetch: %d %q", code, body)
	}
	// Not cached: it is scanned, and refused, again.
	if code, body = fetchWith(t, path(bad), "e2e/scan~b1"); code != 403 || !strings.Contains(body, "Fixture.Malware") {
		t.Errorf("second fetch: %d %q", code, body)
	}
	if code, body = fetchWith(t, path(good), "e2e/scan~b1"); code != 200 {
		t.Fatalf("clean first fetch: %d %q", code, body)
	}

	c := cpClient(t)
	scans := func(n string) []gen.ScanVerdict {
		r, err := c.GetPackageWhyWithResponse(t.Context(), "pkg:npm/"+n+"@1.0.0")
		if err != nil || r.JSON200 == nil || r.JSON200.Scans == nil {
			return nil
		}
		return *r.JSON200.Scans
	}
	waitFor(t, "the refusal as evidence in why", func() bool {
		s := scans(bad)
		return len(s) >= 2 && s[0].Scanner == "fixture-scanner" && s[0].Outcome == gen.Fail &&
			s[0].Reason == "Fixture.Malware FOUND" && len(s[0].Findings) == 1 && *s[0].Findings[0].Title == "Fixture.Malware"
	})
	waitFor(t, "the pass in why", func() bool {
		s := scans(good)
		return len(s) == 1 && s[0].Outcome == gen.Pass
	})
	waitFor(t, "the scan.verdict webhook", func() bool {
		return slices.ContainsFunc(webhooks(t), func(r fixtureregistry.Received) bool {
			var e gen.WebhookEvent
			return json.Unmarshal(r.Body, &e) == nil && e.Type == gen.WebhookEventTypeScanVerdict && e.Scan != nil &&
				e.Scan.Purl == "pkg:npm/"+bad+"@1.0.0" && e.Scan.Outcome == gen.Fail
		})
	})
}
