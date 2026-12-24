//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/test/fixtureregistry"
)

// TestDependencyTrack (ROADMAP M7 exit): a finished build's SBOM appears
// in Dependency-Track, as its project's version for the branch; a
// Dependency-Track finding of it appears as a finding of source dtrack;
// and an analysis there becomes a VEX statement here (DESIGN §7.6). The
// stack's Dependency-Track is the fake in test/fixtureregistry.
func TestDependencyTrack(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("uses the fake Dependency-Track")
	}
	ns := time.Now().UnixNano()
	project, branch := fmt.Sprintf("e2e/dtrack-%d", ns), "release-1"
	ref := project + "~b1"
	const n = "airlock-fixture-hello"
	purl := "pkg:npm/" + n + "@1.0.0"
	if code, body := fetchWith(t, "/npm/"+n+"/-/"+n+"-1.0.0.tgz", ref); code != 200 {
		t.Fatalf("fetch as %s: %d %q", ref, code, body)
	}
	c := cpClient(t)
	waitFor(t, ref+" in the ledger", func() bool {
		r, err := c.GetBuildWithResponse(t.Context(), ref)
		return err == nil && r.JSON200 != nil && r.JSON200.Versions == 1
	})
	done := time.Now().UTC().Format(time.RFC3339)
	if code, body := put(t, "/airlock/v1/build", ref, `{"branch":"`+branch+`","finished_at":"`+done+`"}`); code != 202 {
		t.Fatalf("build metadata: %d %s", code, body)
	}
	waitFor(t, "the build's SBOM in Dependency-Track", func() bool {
		return slices.ContainsFunc(dtrackUploads(t), func(u fixtureregistry.DTrackUpload) bool {
			return u.Project == project && u.Version == branch && slices.Contains(u.Components, purl)
		})
	})

	vulnID := fmt.Sprintf("INT-DT-%d", ns)
	dtrackFixture(t, "vulnerability", fmt.Sprintf(`{"vulnId":%q,"severity":"HIGH","purl":%q,"title":"Found by Dependency-Track"}`, vulnID, purl))
	if r, err := c.SyncDTrackWithResponse(t.Context()); err != nil || r.StatusCode() != 202 {
		t.Fatalf("sync: %v %v", err, r)
	}
	src, pkg := "dtrack", "pkg:npm/"+n
	waitFor(t, "the Dependency-Track finding in Airlock", func() bool {
		l, err := c.ListFindingsWithResponse(t.Context(), &gen.ListFindingsParams{Source: &src, Package: &pkg})
		return err == nil && l.JSON200 != nil && slices.ContainsFunc(l.JSON200.Items, func(f gen.Finding) bool {
			return f.Advisory.Id == vulnID && f.Version == "1.0.0" && f.Advisory.Severity == gen.AdvisorySummarySeverityHigh
		})
	})

	dtrackFixture(t, "analysis", fmt.Sprintf(`{"project":%q,"version":%q,"purl":%q,"vulnId":%q,"state":"NOT_AFFECTED","detail":"not reachable from our code"}`, project, branch, purl, vulnID))
	if r, err := c.SyncDTrackWithResponse(t.Context()); err != nil || r.StatusCode() != 202 {
		t.Fatalf("sync: %v %v", err, r)
	}
	waitFor(t, "the analysis as a VEX statement", func() bool {
		l, err := c.ListVEXWithResponse(t.Context(), &gen.ListVEXParams{Package: &pkg})
		return err == nil && l.JSON200 != nil && slices.ContainsFunc(l.JSON200.Items, func(s gen.VEXStatement) bool {
			return s.Advisory == vulnID && s.Source == "dtrack" && s.Status == gen.VEXStatementStatusNotAffected && s.Versions == "1.0.0" && s.Detail == "not reachable from our code"
		})
	})
}

func dtrackUploads(t *testing.T) []fixtureregistry.DTrackUpload {
	t.Helper()
	out, stderr, err := docker(t, time.Minute, compose("exec", "-T", "fixtureregistry", "wget", "-q", "-O", "-", "http://127.0.0.1:8081/dtrack/_fixture/uploads")...)
	if err != nil {
		t.Fatalf("read Dependency-Track uploads: %v: %s %s", err, out, stderr)
	}
	var got []fixtureregistry.DTrackUpload
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("uploads %q: %v", out, err)
	}
	return got
}

func dtrackFixture(t *testing.T, what, body string) {
	t.Helper()
	out, stderr, err := docker(t, time.Minute, compose("exec", "-T", "fixtureregistry", "wget", "-q", "-O", "-",
		"--header", "Content-Type: application/json", "--post-data", body, "http://127.0.0.1:8081/dtrack/_fixture/"+what)...)
	if err != nil {
		t.Fatalf("Dependency-Track fixture %s: %v: %s %s", what, err, out, stderr)
	}
}
