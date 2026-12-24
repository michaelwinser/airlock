package api_test

import (
	"encoding/json"
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/policy"
)

func TestDecisionWebhookEvent(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in   policy.DecisionChange
		want string
	}{
		{
			policy.DecisionChange{PURL: "pkg:npm/a@1.0.0", From: "allowed", To: "denied", Cause: "policy changed", Rules: []string{"org/bad"}, At: t0},
			`{"decision":{"cause":"policy changed","previous_state":"allowed","purl":"pkg:npm/a@1.0.0","rules":["org/bad"],"state":"denied"},"id":"evt_1","occurred_at":"2026-12-23T12:00:00Z","type":"decision.changed"}`,
		},
		{
			policy.DecisionChange{PURL: "pkg:npm/a@2.0.0", To: "pending", Cause: "new version", At: t0},
			`{"decision":{"cause":"new version","purl":"pkg:npm/a@2.0.0","rules":[],"state":"pending"},"id":"evt_1","occurred_at":"2026-12-23T12:00:00Z","type":"decision.changed"}`,
		},
	} {
		b, err := api.DecisionWebhookEvent("evt_1", c.in)
		if err != nil {
			t.Fatal(err)
		}
		var got, want any
		_ = json.Unmarshal(b, &got)
		_ = json.Unmarshal([]byte(c.want), &want)
		gb, _ := json.Marshal(got)
		wb, _ := json.Marshal(want)
		if string(gb) != string(wb) {
			t.Errorf("got %s\nwant %s", b, c.want)
		}
	}
}
