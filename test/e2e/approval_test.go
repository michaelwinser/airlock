//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// publishPackage has the fixture registry publish a version now, adding
// the package if it is new.
func publishPackage(t *testing.T, ecosystem, name, version string) {
	t.Helper()
	body := fmt.Sprintf(`{"ecosystem":%q,"name":%q,"version":%q}`, ecosystem, name, version)
	out, stderr, err := docker(t, time.Minute, compose("exec", "-T", "fixtureregistry", "wget", "-q", "-O", "-",
		"--header", "Content-Type: application/json", "--post-data", body, "http://127.0.0.1:8081/_fixture/publish")...)
	if err != nil {
		t.Fatalf("publish %s %s %s: %v: %s %s", ecosystem, name, version, err, out, stderr)
	}
}

// approvalEvent finds an approval.* webhook for a version.
func approvalEvent(t *testing.T, typ, purl string) (gen.ApprovalRequest, bool) {
	t.Helper()
	for _, r := range webhooks(t) {
		var e gen.WebhookEvent
		if json.Unmarshal(r.Body, &e) != nil || string(e.Type) != typ || e.Approval == nil || r.Delivery != e.Id {
			continue
		}
		if e.Approval.Purl == purl {
			return *e.Approval, true
		}
	}
	return gen.ApprovalRequest{}, false
}

// TestApproval is ROADMAP M6's first exit criterion: a version an
// approval rule matches is refused as pending, saying how to get it
// approved; the control plane opens one request, with a webhook; once
// approved, the install succeeds within 60 s.
func TestApproval(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("publishes a package to the fixture registry")
	}
	ns := time.Now().UnixNano()
	name := fmt.Sprintf("airlock-fixture-apr-%d", ns)
	purl := "pkg:npm/" + name + "@1.0.0"
	path := "/npm/" + name + "/-/" + name + "-1.0.0.tgz"
	publishPackage(t, "npm", name, "1.0.0")
	const revision = "airlock_edge_snapshot_revision"
	before := edgeMetric(t, revision)
	applyPolicy(t, fmt.Sprintf("e2e-approval-%d", ns), `  rules:
    - name: approve-new
      when: 'pkg.name.startsWith("airlock-fixture-apr-")'
      effect: require
      require: { approval: { group: security } }
      mode: enforce
`)
	waitFor(t, "the edge to hold the policy", func() bool { return edgeMetric(t, revision) > before })

	// Refused at admission, as pending, with the next step.
	code, body := fetchWith(t, path, "e2e/approval~b1")
	if code != 403 || !strings.Contains(body, "pending approval: rule e2e-approval-") || !strings.Contains(body, "airlockctl approve "+purl) {
		t.Fatalf("%s: %d %q; want refused as pending approval", path, code, body)
	}
	c := cpClient(t)
	var req gen.ApprovalRequest
	waitFor(t, "an open approval request for "+purl, func() bool {
		r, err := c.GetApprovalWithResponse(t.Context(), purl)
		if err != nil || r.JSON200 == nil {
			return false
		}
		req = *r.JSON200
		return true
	})
	if req.State != gen.ApprovalRequestStateOpen || len(req.Groups) != 1 || req.Groups[0] != "security" || len(req.Rules) != 1 {
		t.Errorf("request %+v", req)
	}
	waitFor(t, "the approval.requested webhook", func() bool { _, ok := approvalEvent(t, "approval.requested", purl); return ok })
	// The decision reaches the engine's denylist: refused there too.
	waitFor(t, "the engine to refuse it as pending", func() bool {
		code, body := fetchWith(t, path, "e2e/approval~b2")
		return code == 403 && strings.Contains(body, "decision d_")
	})

	start := time.Now()
	r, err := c.DecideApprovalWithResponse(t.Context(), gen.ApprovalDecision{Purl: purl, Decision: gen.ApprovalDecisionDecisionApprove, By: "e2e-approver"})
	if err != nil || r.JSON200 == nil || r.JSON200.State != gen.ApprovalRequestStateApproved {
		t.Fatalf("approve: %v %s", err, r.Body)
	}
	waitOK(t, path, start)
	t.Logf("installable %s after the approval", time.Since(start).Round(time.Second))
	if got, err := install(t, installCase{client: "npm", pkg: name, version: "1.0.0"}, "e2e/approval~i1"); err != nil || got != "1.0.0" {
		t.Errorf("npm install after approval: %q %v", got, err)
	}
	waitFor(t, "the approval.decided webhook", func() bool {
		a, ok := approvalEvent(t, "approval.decided", purl)
		return ok && a.State == gen.ApprovalRequestStateApproved && a.DecidedBy != nil && *a.DecidedBy == "e2e-approver"
	})
	why, err := c.GetPackageWhyWithResponse(t.Context(), purl)
	if err != nil || why.JSON200 == nil || why.JSON200.Decision == nil || why.JSON200.Decision.State != gen.DecisionStateAllowed ||
		why.JSON200.Decision.Matches[0].Satisfied == nil || *why.JSON200.Decision.Matches[0].Satisfied != gen.RuleMatchSatisfiedApproved {
		t.Errorf("why after approval: %v %s", err, why.Body)
	}
}

// TestApprovalLiftsCooldown: a version in cooldown is hidden; asked for
// and approved, it is served within 60 s while the rest of the package
// stays in cooldown.
func TestApprovalLiftsCooldown(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("publishes a package to the fixture registry")
	}
	ns := time.Now().UnixNano()
	name := fmt.Sprintf("airlock-fixture-cool-%d", ns)
	publishPackage(t, "npm", name, "1.0.0")
	publishPackage(t, "npm", name, "1.1.0")
	start := time.Now()
	applyPolicy(t, fmt.Sprintf("e2e-cooldown-lift-%d", ns), `  rules:
    - name: cooldown
      when: 'pkg.ecosystem == "npm"'
      effect: require
      require: { age: 48h }
      mode: enforce
`)
	tarball := func(v string) string { return "/npm/" + name + "/-/" + name + "-" + v + ".tgz" }
	waitNot(t, tarball("1.1.0"), 200, start)
	c := cpClient(t)
	purl := "pkg:npm/" + name + "@1.1.0"
	asked, err := c.RequestApprovalWithResponse(t.Context(), gen.ApprovalAsk{Purl: purl, By: "e2e-dev", Reason: "urgent fix"})
	if err != nil || asked.JSON200 == nil || asked.JSON200.State != gen.ApprovalRequestStateOpen {
		t.Fatalf("request: %v %s", err, asked.Body)
	}
	start = time.Now()
	if r, err := c.DecideApprovalWithResponse(t.Context(), gen.ApprovalDecision{Purl: purl, Decision: gen.ApprovalDecisionDecisionApprove, By: "e2e-approver"}); err != nil || r.JSON200 == nil {
		t.Fatalf("approve: %v", err)
	}
	waitOK(t, tarball("1.1.0"), start)
	if body := fetchBody(t, "/npm/"+name, "e2e/approval"); !strings.Contains(body, `"1.1.0"`) {
		t.Errorf("metadata after the approval does not list 1.1.0:\n%s", body)
	}
	if code, _ := fetchWith(t, tarball("1.0.0"), "e2e/approval~c1"); code == 200 {
		t.Error("1.0.0, not approved, left cooldown too")
	}
}
