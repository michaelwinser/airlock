//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"testing"

	gen "github.com/michaelwinser/airlock/api"
)

func cpURL() string { return "https://localhost:" + envOr("AIRLOCK_CP_PORT", "8444") }

func adminToken() string { return envOr("AIRLOCK_ADMIN_TOKEN", "dev-admin-token-0123456789abcdef") }

// cpClient is an API client of the stack's control plane, holding the
// development admin token.
func cpClient(t *testing.T) *gen.ClientWithResponses {
	t.Helper()
	c, err := gen.NewClientWithResponses(cpURL(), gen.WithHTTPClient(edgeClient(t)),
		gen.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer "+adminToken())
			return nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestControlPlaneIsUp: the stack's control plane serves its API over TLS
// with the development certificate, has migrated its database, and
// refuses callers without the token.
func TestControlPlaneIsUp(t *testing.T) {
	resp, err := cpClient(t).GetStatusWithResponse(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if resp.JSON200 == nil || !resp.JSON200.Database.Ok || resp.JSON200.Database.SchemaVersion < 1 {
		t.Fatalf("status %d %s, want the database up and migrated", resp.StatusCode(), resp.Body)
	}
	r := get(t, edgeClient(t), cpURL()+"/v1/status", "")
	_ = r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Errorf("status without a token: %d, want 401", r.StatusCode)
	}
}
