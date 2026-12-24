package api_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

type fakePolicy struct{ signed policy.Signed }

func (f fakePolicy) Snapshot(context.Context) (policy.Signed, error) { return f.signed, nil }

func TestGetSnapshot(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	if _, err := ids.CreateEdge(t.Context(), "admin", "edge-us-1"); err != nil {
		t.Fatal(err)
	}
	tok, _ := ids.IssueEdgeToken(t.Context(), "admin", "edge-us-1")
	// Not re-encoded: odd spacing survives, since the signature covers these bytes.
	envelope := []byte(`{"snapshot":{"revision":  12},"key_id":"k","signature":"ed25519:s"}`)
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 8}, Identity: ids,
		Policy: fakePolicy{policy.Signed{Revision: 12, Envelope: envelope}},
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	get := func(bearer, inm string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/dataplane/snapshot", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		if inm != "" {
			req.Header.Set("If-None-Match", inm)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	edge := tok.Secret.Reveal()
	w := get(edge, "")
	if w.Code != 200 || w.Body.String() != string(envelope) || w.Header().Get("ETag") != `"12"` || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("GET: %d %q ETag %q Cache-Control %q", w.Code, w.Body, w.Header().Get("ETag"), w.Header().Get("Cache-Control"))
	}
	for inm, code := range map[string]int{`"12"`: 304, `W/"12"`: 304, `"11", "12"`: 304, `*`: 304, `"11"`: 200} {
		if w := get(edge, inm); w.Code != code || (code == 304 && w.Body.Len() != 0) {
			t.Errorf("If-None-Match %s: %d with %d bytes, want %d", inm, w.Code, w.Body.Len(), code)
		}
	}
	if w := get(token, ""); w.Code != http.StatusForbidden {
		t.Errorf("admin token: %d, want 403 (edges only)", w.Code)
	}
}
