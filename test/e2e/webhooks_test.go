//go:build e2e

package e2e

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// fixtureSecret is AIRLOCK_WEBHOOKS_SECRET in compose.fixtures.yaml.
const fixtureSecret = "whsec_p8WGGn1U6Pc7AfMmWECrbrcMTMu0kRoWVDrwg7ZgyAc="

// TestDecisionChangedSigned: a policy that denies a version in use sends
// decision.changed (allowed to denied, naming the rule), and every
// webhook the fixtures stack received is signed per Standard Webhooks
// with its secret (DESIGN §7.6), checked here independently of Airlock's
// own signing code.
func TestDecisionChangedSigned(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("publishes a package to the fixture registry")
	}
	ns := time.Now().UnixNano()
	name := fmt.Sprintf("airlock-fixture-dch-%d", ns)
	purl := "pkg:npm/" + name + "@1.0.0"
	publishNPM(t, name, "1.0.0")
	waitOK(t, "/npm/"+name+"/-/"+name+"-1.0.0.tgz", time.Now())
	c := cpClient(t)
	// Its publish time too, and the decision that recording it queues
	// (cause release data, in the same transaction): run after the policy
	// below, that would be the decision that changed.
	waitFor(t, "the version's first decision, its publish time, and no decision queued", func() bool {
		r, err := c.GetPackageWhyWithResponse(t.Context(), purl)
		return err == nil && r.JSON200 != nil && r.JSON200.Decision != nil && r.JSON200.Decision.State == gen.DecisionStateAllowed &&
			r.JSON200.PublishedAt != nil && !decisionsQueued(t)
	})
	policyName := fmt.Sprintf("e2e-dch-%d", ns)
	applyPolicy(t, policyName, `  rules:
    - name: deny-dch
      when: 'pkg.name.startsWith("airlock-fixture-dch-")'
      effect: deny
      mode: enforce
`)
	var got *gen.DecisionChange
	waitFor(t, "the decision.changed webhook", func() bool {
		for _, r := range webhooks(t) {
			var e gen.WebhookEvent
			if json.Unmarshal(r.Body, &e) == nil && e.Type == gen.WebhookEventTypeDecisionChanged && e.Decision != nil && e.Decision.Purl == purl {
				got = e.Decision
				return true
			}
		}
		return false
	})
	if got.PreviousState == nil || *got.PreviousState != gen.DecisionChangePreviousStateAllowed || got.State != gen.DecisionChangeStateDenied ||
		len(got.Rules) != 1 || got.Rules[0] != policyName+"/deny-dch" || got.Cause != "policy changed" {
		t.Errorf("decision.changed %+v", got)
	}

	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(fixtureSecret, "whsec_"))
	if err != nil {
		t.Fatal(err)
	}
	signed := 0
	for _, r := range webhooks(t) {
		if r.Signature == "" {
			continue // sent before the stack had a secret
		}
		signed++
		m := hmac.New(sha256.New, key)
		m.Write([]byte(r.ID + "." + r.Timestamp + "." + r.Raw))
		want := "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
		if r.Signature != want || r.ID != r.Delivery {
			t.Errorf("webhook %s (%s): signature %s, want %s", r.Delivery, r.Event, r.Signature, want)
		}
	}
	if signed == 0 {
		t.Error("no webhook was signed")
	}
}

// decisionsQueued reports whether a job deciding versions is queued or
// running.
func decisionsQueued(t *testing.T) bool {
	t.Helper()
	r, err := cpClient(t).GetStatusWithResponse(t.Context())
	if err != nil || r.JSON200 == nil {
		return true
	}
	for _, j := range deref(r.JSON200.Jobs) {
		if j.Kind == "policy.decide" && j.Queued > 0 {
			return true
		}
	}
	return false
}
