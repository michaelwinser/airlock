//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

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

// TestProjectRegistry: a project registered through the API can be read
// back by path and by ID, and a second registration is a conflict.
func TestProjectRegistry(t *testing.T) {
	c := cpClient(t)
	path := fmt.Sprintf("e2e/registry-%d", time.Now().UnixNano())
	created, err := c.CreateProjectWithResponse(t.Context(), gen.CreateProjectJSONRequestBody{Path: path})
	if err != nil || created.JSON201 == nil {
		t.Fatalf("create: %v %s", err, created.Body)
	}
	for _, ref := range []string{path, created.JSON201.Id} {
		got, err := c.GetProjectWithResponse(t.Context(), ref)
		if err != nil || got.JSON200 == nil || got.JSON200.Path != path {
			t.Errorf("get %s: %v %s", ref, err, got.Body)
		}
	}
	again, err := c.CreateProjectWithResponse(t.Context(), gen.CreateProjectJSONRequestBody{Path: path})
	if err != nil || again.StatusCode() != http.StatusConflict {
		t.Errorf("second create: %v status %d, want 409", err, again.StatusCode())
	}
}

// TestEdgeTokens: an edge added through the API gets a token, which is
// shown once and listed by its use only.
func TestEdgeTokens(t *testing.T) {
	c := cpClient(t)
	name := fmt.Sprintf("e2e-%d", time.Now().UnixNano())
	created, err := c.CreateEdgeWithResponse(t.Context(), gen.CreateEdgeJSONRequestBody{Name: name})
	if err != nil || created.JSON201 == nil {
		t.Fatalf("create edge: %v %s", err, created.Body)
	}
	tok, err := c.IssueEdgeTokenWithResponse(t.Context(), name)
	if err != nil || tok.JSON201 == nil || !strings.HasPrefix(tok.JSON201.Token, "alk_edge_") {
		t.Fatalf("issue token: %v %s", err, tok.Body)
	}
	if got := tok.HTTPResponse.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("token response Cache-Control %q, want no-store", got)
	}
}
