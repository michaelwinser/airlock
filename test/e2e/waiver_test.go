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

// waiverEvent finds a waiver.* webhook for a waiver.
func waiverEvent(t *testing.T, typ, id string) bool {
	t.Helper()
	for _, r := range webhooks(t) {
		var e gen.WebhookEvent
		if json.Unmarshal(r.Body, &e) == nil && string(e.Type) == typ && e.Waiver != nil && e.Waiver.Id == id {
			return true
		}
	}
	return false
}

// TestWaiverExpires is ROADMAP M6's waiver criterion: a waiver lets a
// denied version through; when it expires, the version is denied again,
// the decision's history says why, and waiver.expired is sent.
func TestWaiverExpires(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("publishes a package to the fixture registry")
	}
	ns := time.Now().UnixNano()
	name := fmt.Sprintf("airlock-fixture-wvr-%d", ns)
	purl := "pkg:npm/" + name + "@1.0.0"
	path := "/npm/" + name + "/-/" + name + "-1.0.0.tgz"
	publishNPM(t, name, "1.0.0")
	policyName := fmt.Sprintf("e2e-waiver-%d", ns)
	applyPolicy(t, policyName, `  rules:
    - name: deny-wvr
      when: 'pkg.name.startsWith("airlock-fixture-wvr-")'
      effect: deny
      mode: enforce
`)
	waitRefused(t, path, "deny-wvr", time.Now())

	c := cpClient(t)
	expires := time.Now().Add(40 * time.Second)
	r, err := c.AddWaiverWithResponse(t.Context(), gen.WaiverCreate{
		Purl: purl, Rules: []string{policyName + "/deny-wvr"}, Reason: "e2e: vendor confirmed a false positive", By: "e2e-approver", ExpiresAt: expires,
	})
	if err != nil || r.JSON201 == nil {
		t.Fatalf("add waiver: %v %s", err, r.Body)
	}
	w := *r.JSON201
	waitOK(t, path, time.Now())
	waitFor(t, "the waiver.added webhook", func() bool { return waiverEvent(t, "waiver.added", w.Id) })
	// Expiring within a week: warned at once.
	waitFor(t, "the waiver.expiring webhook", func() bool { return waiverEvent(t, "waiver.expiring", w.Id) })

	// It expires: denied again, as the policy says.
	time.Sleep(time.Until(expires))
	waitRefused(t, path, "deny-wvr", expires)
	t.Logf("refused again %s after the waiver expired", time.Since(expires).Round(time.Second))
	waitFor(t, "the waiver.expired webhook", func() bool { return waiverEvent(t, "waiver.expired", w.Id) })
	why, err := c.GetPackageWhyWithResponse(t.Context(), purl)
	if err != nil || why.JSON200 == nil || why.JSON200.Decision == nil {
		t.Fatalf("why: %v", err)
	}
	h := why.JSON200.History
	if why.JSON200.Decision.State != gen.DecisionStateDenied || h[len(h)-1].Cause != "waiver "+w.Id+" expired" {
		t.Errorf("why after expiry: %s", why.Body)
	}
	if got, err := c.GetWaiverWithResponse(t.Context(), w.Id); err != nil || got.JSON200 == nil || got.JSON200.State != gen.WaiverStateExpired {
		t.Errorf("waiver after expiry: %v %s", err, got.Body)
	}
	if !strings.Contains(string(why.Body), "waiver "+w.Id+" added") {
		t.Errorf("why does not record the waiver being added: %s", why.Body)
	}
}
