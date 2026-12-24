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

// TestRescanDenies (DESIGN §7.6): a scan rule asks for a version's
// artifact to be scanned again once its pass is older than valid_for; an
// edge that served it has the scanner scan it, and a failing verdict
// denies the version, cached or not, with the scanner as evidence.
func TestRescanDenies(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("uses the fixture scanner")
	}
	ns := time.Now().UnixNano()
	name := fmt.Sprintf("airlock-fixture-rescan-%d", ns)
	purl := "pkg:npm/" + name + "@1.0.0"
	publishNPM(t, name, "1.0.0")
	path := "/npm/" + name + "/-/" + name + "-1.0.0.tgz"
	if code, body := fetchWith(t, path, "e2e/rescan~b1"); code != 200 {
		t.Fatalf("first fetch: %d %q", code, body)
	}
	applyPolicy(t, fmt.Sprintf("e2e-rescan-%d", ns), `  rules:
    - name: scanned
      when: 'pkg.name == "`+name+`"'
      effect: require
      require: { scan: { scanner: fixture-scanner, valid_for: 1m } }
      mode: enforce
`)
	// The scanner's signatures change: it now refuses the package.
	out, stderr, err := docker(t, time.Minute, compose("exec", "-T", "fixtureregistry", "wget", "-q", "-O", "-", "--post-data", "",
		"http://127.0.0.1:8081/scan/flag?name="+name)...)
	if err != nil {
		t.Fatalf("flag the package: %v: %s %s", err, out, stderr)
	}
	c := cpClient(t)
	why := func() *gen.Why {
		r, err := c.GetPackageWhyWithResponse(t.Context(), purl)
		if err != nil || r.JSON200 == nil {
			return nil
		}
		return r.JSON200
	}
	waitFor(t, "the first fetch's pass, and the version allowed", func() bool {
		w := why()
		return w != nil && w.Decision != nil && w.Decision.State == gen.DecisionStateAllowed && w.Scans != nil && len(*w.Scans) == 1 && (*w.Scans)[0].Outcome == gen.Pass
	})
	// Within valid_for, a rescan, the scanner's refusal and the denial.
	deadline := time.Now().Add(3 * time.Minute)
	for {
		code, body := fetchWith(t, path, "e2e/rescan~b1")
		if code == 403 && strings.Contains(body, "rule e2e-rescan-") && strings.Contains(body, "scan:fixture-scanner") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("waited 3m for the rescan to deny the cached artifact; last fetch %d %q; why %+v", code, body, why())
		}
		time.Sleep(time.Second)
	}
	w := why()
	if w == nil || w.Scans == nil || len(*w.Scans) < 2 || (*w.Scans)[0].Outcome != gen.Fail || (*w.Scans)[0].Reason != "Fixture.Malware FOUND" {
		t.Errorf("why after the rescan: %+v", w)
	}
	if w != nil && w.Rescans != nil && len(*w.Rescans) > 0 {
		t.Errorf("a failing verdict asks for no more rescans: %+v", *w.Rescans)
	}
	hist := w.History
	if len(hist) == 0 || hist[len(hist)-1].Cause != "scan verdict" {
		t.Errorf("the denial's cause: %+v", hist)
	}
}
