//go:build e2e

package e2e

import (
	"fmt"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"

	gen "github.com/michaelwinser/airlock/api"
)

// TestNewNetworkIsFlagged: a project seen from a second network is
// flagged, once, and its first network is not (ROADMAP M2).
func TestNewNetworkIsFlagged(t *testing.T) {
	admin := cpClient(t)
	name := fmt.Sprintf("e2e-anomaly-%d", time.Now().UnixNano())
	edge := newEdge(t, name)
	project := "e2e/" + name
	ident := project + "~b1"
	send := func(ips ...string) {
		t.Helper()
		batch := gen.EventBatch{Schema: "airlock.events/v1", BatchId: ulid.Make().String()}
		for _, ip := range ips {
			batch.Events = append(batch.Events, gen.UsageEvent{
				Id: ulid.Make().String(), Type: "usage.artifact", At: time.Now().UTC(), Identity: &ident,
				Ecosystem: "npm", Kind: "metadata", Status: 200, Cache: "hit", SourceIp: &ip,
			})
		}
		if r, err := edge.IngestEventsWithResponse(t.Context(), batch); err != nil || r.JSON200 == nil || r.JSON200.Accepted != len(ips) {
			t.Fatalf("ingest: %v %s", err, r.Body)
		}
	}
	send("10.20.0.1", "10.20.0.2") // the baseline
	send("192.0.2.9")              // new
	send("192.0.2.10", "10.20.0.3")

	r, err := admin.ListAnomaliesWithResponse(t.Context(), &gen.ListAnomaliesParams{Project: &project})
	if err != nil || r.JSON200 == nil {
		t.Fatalf("anomalies: %v %s", err, r.Body)
	}
	if got := r.JSON200.Items; len(got) != 1 || got[0].Network != "192.0.2.0/24" || got[0].SourceIp != "192.0.2.9" || got[0].Identity != ident {
		t.Errorf("anomalies of %s: %+v, want one, for 192.0.2.0/24", project, got)
	}
}

// newEdge creates an edge principal and returns a client with its token.
func newEdge(t *testing.T, name string) *gen.ClientWithResponses {
	t.Helper()
	admin := cpClient(t)
	if r, err := admin.CreateEdgeWithResponse(t.Context(), gen.CreateEdgeJSONRequestBody{Name: name}); err != nil || r.JSON201 == nil {
		t.Fatalf("create edge: %v", err)
	}
	tok, err := admin.IssueEdgeTokenWithResponse(t.Context(), name)
	if err != nil || tok.JSON201 == nil {
		t.Fatalf("issue token: %v", err)
	}
	return cpClientWith(t, tok.JSON201.Token)
}
