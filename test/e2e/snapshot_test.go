//go:build e2e

package e2e

import (
	"crypto/ed25519"
	"fmt"
	"net/http"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// TestSnapshotIsSigned: an edge gets a snapshot signed with the
// development key, listing a newly registered project in a new revision,
// and a 304 for the revision it holds.
func TestSnapshotIsSigned(t *testing.T) {
	admin := cpClient(t)
	name := fmt.Sprintf("e2e-snapshot-%d", time.Now().UnixNano())
	edge := newEdge(t, name)
	pub, err := snapshot.LoadPublicKey("../../deploy/compose/.certs/snapshot-signing.pub")
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(etag string) (*gen.GetSnapshotResponse, snapshot.Snapshot) {
		t.Helper()
		v2 := snapshot.SchemaV2
		params := &gen.GetSnapshotParams{Schema: &v2}
		if etag != "" {
			params.IfNoneMatch = &etag
		}
		r, err := edge.GetSnapshotWithResponse(t.Context(), params)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode() != http.StatusOK {
			return r, snapshot.Snapshot{}
		}
		s, err := snapshot.Open(r.Body, pub)
		if err != nil {
			t.Fatalf("open snapshot: %v", err)
		}
		return r, s
	}

	r1, s1 := fetch("")
	etag := r1.HTTPResponse.Header.Get("ETag")
	if r1.StatusCode() != http.StatusOK || etag != fmt.Sprintf(`"%d"`, s1.Revision) {
		t.Fatalf("first fetch: %d, ETag %q, revision %d", r1.StatusCode(), etag, s1.Revision)
	}
	if r, _ := fetch(etag); r.StatusCode() != http.StatusNotModified {
		t.Errorf("If-None-Match the current ETag: %d, want 304", r.StatusCode())
	}
	project := "e2e/" + name
	if r, err := admin.CreateProjectWithResponse(t.Context(), gen.CreateProjectJSONRequestBody{Path: project}); err != nil || r.JSON201 == nil {
		t.Fatalf("create project: %v", err)
	}
	r2, s2 := fetch(etag)
	if r2.StatusCode() != http.StatusOK || s2.Revision <= s1.Revision || !s2.Identity.Registered(project) {
		t.Errorf("after registering %s: %d, revision %d (was %d), registered %v", project, r2.StatusCode(), s2.Revision, s1.Revision, s2.Identity.Registered(project))
	}
	if s2.Schema != snapshot.SchemaV2 || s2.Decisions == nil {
		t.Errorf("asked for v2, got %s with decisions %v", s2.Schema, s2.Decisions)
	}
	checkV1(t, edge, pub, s2.Revision)
	if r, err := admin.GetSnapshotWithResponse(t.Context(), &gen.GetSnapshotParams{}); err != nil || r.StatusCode() != http.StatusForbidden {
		t.Errorf("admin token: %v %d, want 403", err, r.StatusCode())
	}
}

// checkV1 fetches the snapshot without schema, as edges from before M4
// ask, and wants the same revision in its v1 form.
func checkV1(t *testing.T, edge *gen.ClientWithResponses, pub ed25519.PublicKey, revision int64) {
	t.Helper()
	r, err := edge.GetSnapshotWithResponse(t.Context(), &gen.GetSnapshotParams{})
	if err != nil {
		t.Fatal(err)
	}
	s, err := snapshot.Open(r.Body, pub)
	if err != nil || s.Schema != snapshot.SchemaV1 || s.Revision != revision || r.HTTPResponse.Header.Get("ETag") != fmt.Sprintf(`"%d-v1"`, revision) {
		t.Errorf("v1: %v, %s revision %d ETag %s", err, s.Schema, s.Revision, r.HTTPResponse.Header.Get("ETag"))
	}
}
