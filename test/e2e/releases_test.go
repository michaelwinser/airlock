//go:build e2e

package e2e

import (
	"fmt"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// TestNewReleasePreEvaluated is ROADMAP M6's release-data criterion: a
// version published upstream of a package in use is put in the catalog
// and decided from release data, with its approval request open, before
// any build fetches it; why gives its publish time and when its cooldown
// ends.
func TestNewReleasePreEvaluated(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("publishes a package to the fixture registry")
	}
	ns := time.Now().UnixNano()
	name := fmt.Sprintf("airlock-fixture-rel-%d", ns)
	publishNPM(t, name, "1.0.0")
	applyPolicy(t, fmt.Sprintf("e2e-releases-%d", ns), `  rules:
    - name: approve-majors
      when: 'pkg.name.startsWith("airlock-fixture-rel-") && version.version.startsWith("2.")'
      effect: require
      require: { approval: {} }
      mode: enforce
`)
	// In use: a build fetches 1.0.0.
	waitOK(t, "/npm/"+name+"/-/"+name+"-1.0.0.tgz", time.Now())

	// 2.0.0 is released; no build asks for it.
	published := time.Now()
	publishNPM(t, name, "2.0.0")
	purl := "pkg:npm/" + name + "@2.0.0"
	c := cpClient(t)
	var req gen.ApprovalRequest
	waitFor(t, "an approval request for "+purl+" from release data", func() bool {
		r, err := c.GetApprovalWithResponse(t.Context(), purl)
		if err != nil || r.JSON200 == nil {
			return false
		}
		req = *r.JSON200
		return true
	})
	t.Logf("request open %s after the release", time.Since(published).Round(time.Second))
	if req.State != gen.ApprovalRequestStateOpen {
		t.Errorf("request %+v", req)
	}
	waitFor(t, "the approval.requested webhook", func() bool { _, ok := approvalEvent(t, "approval.requested", purl); return ok })

	why, err := c.GetPackageWhyWithResponse(t.Context(), purl)
	if err != nil || why.JSON200 == nil {
		t.Fatalf("why: %v", err)
	}
	w := why.JSON200
	if w.Decision == nil || w.Decision.State != gen.DecisionStatePending || w.History[0].Cause != "new version" {
		t.Errorf("decision before any fetch: %s", why.Body)
	}
	if w.PublishedAt == nil || w.PublishedAt.Sub(published).Abs() > time.Minute {
		t.Errorf("published_at %v; want about %v", w.PublishedAt, published)
	}
	var age time.Duration
	for _, a := range w.Cooldown {
		if d, err := time.ParseDuration(a.Age); err == nil && a.Mode == gen.AgeRuleModeEnforce {
			age = max(age, d)
		}
	}
	if age > 0 && (w.CooldownUntil == nil || !w.CooldownUntil.Equal(w.PublishedAt.Add(age))) {
		t.Errorf("cooldown_until %v; want published_at + %s", w.CooldownUntil, age)
	}
}
