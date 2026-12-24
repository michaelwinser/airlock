//go:build e2e

package e2e

import (
	"fmt"
	"slices"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// TestBuildVulns is ROADMAP M5's third exit criterion: a build's
// vulnerability report is the project's report restricted to the build's
// components.
func TestBuildVulns(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("uses the fixture packages")
	}
	project := fmt.Sprintf("e2e/buildvulns-%d", time.Now().UnixNano())
	const n = "airlock-fixture-hello"
	// b1 fetches the npm fixture's 1.0.0 (AIRLOCK-FIXTURE-NPM-1); b2 the
	// gem fixture's 1.0.0, which an advisory published here affects.
	id := fmt.Sprintf("AIRLOCK-E2E-BV-%d", time.Now().UnixNano())
	var gem []fixture1
	for _, f := range fixtures(t) {
		if f.ecosystem == "gem" {
			gem = append(gem, f)
		}
	}
	advisory(t, id, "1.0.0", gem, false)
	for b, path := range map[string]string{"b1": "/npm/" + n + "/-/" + n + "-1.0.0.tgz", "b2": "/gem/gems/" + n + "-1.0.0.gem"} {
		if code, body := fetchWith(t, path, project+"~"+b); code != 200 {
			t.Fatalf("%s: %d %q", path, code, body)
		}
	}
	c := cpClient(t)
	var all []gen.Finding
	waitFor(t, "the project's findings for both builds", func() bool {
		all = findings(t, c, gen.ListFindingsParams{Project: &project})
		return slices.ContainsFunc(all, func(f gen.Finding) bool { return f.Advisory.Id == id }) &&
			slices.ContainsFunc(all, func(f gen.Finding) bool { return f.Advisory.Id == "AIRLOCK-FIXTURE-NPM-1" })
	})
	for _, b := range []string{"b1", "b2"} {
		checkBuildFindings(t, c, project+"~"+b, all)
	}
}

// findings lists findings; nil (and the status) until the ledger knows
// the project or build.
func findings(t *testing.T, c *gen.ClientWithResponses, p gen.ListFindingsParams) []gen.Finding {
	t.Helper()
	r, err := c.ListFindingsWithResponse(t.Context(), &p)
	if err != nil {
		t.Fatalf("findings: %v", err)
	}
	if r.JSON200 == nil {
		return nil
	}
	return r.JSON200.Items
}

// checkBuildFindings: ref's findings are exactly those of the project's
// findings all whose version ref fetched.
func checkBuildFindings(t *testing.T, c *gen.ClientWithResponses, ref string, all []gen.Finding) {
	t.Helper()
	r, err := c.GetBuildWithResponse(t.Context(), ref)
	if err != nil || r.JSON200 == nil {
		t.Fatalf("%s: %v", ref, err)
	}
	in := map[string]bool{}
	for _, comp := range r.JSON200.Components {
		in[comp.Purl+"@"+comp.Version] = true
	}
	var want, got []string
	for _, f := range all {
		if in[f.Purl+"@"+f.Version] {
			want = append(want, f.Id)
		}
	}
	for _, f := range findings(t, c, gen.ListFindingsParams{Build: &ref}) {
		got = append(got, f.Id)
	}
	slices.Sort(want)
	slices.Sort(got)
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("%s findings %v, want the project's restricted to its components: %v", ref, got, want)
	}
}
