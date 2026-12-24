package api_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/policytest"
	"github.com/michaelwinser/airlock/internal/shared/secret"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

func TestGetSnapshot(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	if _, err := ids.CreateEdge(t.Context(), "admin", "edge-us-1"); err != nil {
		t.Fatal(err)
	}
	tok, _ := ids.IssueEdgeToken(t.Context(), "admin", "edge-us-1")
	// Not re-encoded: odd spacing survives, since the signature covers these bytes.
	envelope := []byte(`{"snapshot":{"revision":  12},"key_id":"k","signature":"ed25519:s"}`)
	fake := &policytest.Fake{Signed: policy.Signed{Revision: 12, Schema: snapshot.SchemaV2, Envelope: envelope}}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 8}, Identity: ids,
		Policy: fake,
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	get := func(bearer, inm string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/dataplane/snapshot?schema=airlock.snapshot%2Fv2", nil)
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
	if w.Code != 200 || w.Body.String() != string(envelope) || w.Header().Get("ETag") != `"12-v2"` || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("GET: %d %q ETag %q Cache-Control %q", w.Code, w.Body, w.Header().Get("ETag"), w.Header().Get("Cache-Control"))
	}
	for inm, code := range map[string]int{`"12-v2"`: 304, `W/"12-v2"`: 304, `"11-v2", "12-v2"`: 304, `*`: 304, `"11-v2"`: 200, `"12"`: 200} {
		if w := get(edge, inm); w.Code != code || (code == 304 && w.Body.Len() != 0) {
			t.Errorf("If-None-Match %s: %d with %d bytes, want %d", inm, w.Code, w.Body.Len(), code)
		}
	}
	if w := get(token, ""); w.Code != http.StatusForbidden {
		t.Errorf("admin token: %d, want 403 (edges only)", w.Code)
	}
	if fake.LastSchema != snapshot.SchemaV2 {
		t.Errorf("asked the policy module for %q", fake.LastSchema)
	}
	// The v1 form of the same revision has its own ETag: the bare
	// revision, which edges from before M4 send back.
	fake.Signed.Schema = snapshot.SchemaV1
	if w := get(edge, `"12-v2"`); w.Code != 200 || w.Header().Get("ETag") != `"12"` {
		t.Errorf("v1: %d ETag %q", w.Code, w.Header().Get("ETag"))
	}
	if w := get(edge, `"12"`); w.Code != 304 {
		t.Errorf("v1 If-None-Match \"12\": %d, want 304", w.Code)
	}
}

func TestGetSnapshotPart(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	if _, err := ids.CreateEdge(t.Context(), "admin", "edge-us-1"); err != nil {
		t.Fatal(err)
	}
	tok, _ := ids.IssueEdgeToken(t.Context(), "admin", "edge-us-1")
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(`{"schema":"airlock.advisories/v1"}`))
	_ = zw.Close()
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 15}, Identity: ids,
		Policy: &policytest.Fake{Parts: map[string][]byte{"abc": gz.Bytes()}},
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	type result struct {
		status       int
		body         string
		uncompressed bool
	}
	get := func(path, bearer string) result {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return result{resp.StatusCode, string(b), resp.Uncompressed}
	}
	// Go's client asks for gzip and decompresses it: what edges see.
	if r := get("/v1/dataplane/snapshot/parts/abc", tok.Secret.Reveal()); r.status != 200 || r.body != `{"schema":"airlock.advisories/v1"}` || !r.uncompressed {
		t.Errorf("part: %+v", r)
	}
	if r := get("/v1/dataplane/snapshot/parts/nope", tok.Secret.Reveal()); r.status != 404 {
		t.Errorf("unknown part: %d", r.status)
	}
	if r := get("/v1/dataplane/snapshot/parts/abc", token); r.status != http.StatusForbidden {
		t.Errorf("admin token: %d, want 403", r.status)
	}
}
