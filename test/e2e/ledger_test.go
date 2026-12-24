//go:build e2e

package e2e

import (
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// ledgerDeadline is M2's exit criterion: usage is queryable within 30 s.
const ledgerDeadline = 30 * time.Second

// checkLedger: for each client, the control plane lists project
// e2e-<client> as a user of the installed version, with both builds of
// this run, within ledgerDeadline of the installs.
func checkLedger(t *testing.T, recs []record, run string) {
	t.Helper()
	c := cpClient(t)
	for _, tc := range cases() {
		purl := ""
		for _, r := range recs {
			if r.Ecosystem == tc.ecosystem && r.Kind == "artifact" && r.Version == tc.version && r.Build == run+"-1" {
				purl = r.PURL
			}
		}
		if purl == "" {
			t.Errorf("%s: no classified download of %s %s to look up", tc.client, tc.pkg, tc.version)
			continue
		}
		project := "e2e-" + tc.client
		deadline := time.Now().Add(ledgerDeadline)
		for {
			u, ok := userOf(t, c, purl+"@"+tc.version, project)
			// Builds counts every run of the project; this run's two are
			// the most recent.
			if ok && u.BuildCount >= 2 && u.LastBuild != nil && u.LastBuild.Name == run+"-2" && u.Version == tc.version {
				break
			}
			if time.Now().After(deadline) {
				t.Errorf("%s: within %s, package users %s@%s did not list %s with build %s-2 (got %+v, found %v)",
					tc.client, ledgerDeadline, purl, tc.version, project, run, u, ok)
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
}

func userOf(t *testing.T, c *gen.ClientWithResponses, purl, project string) (gen.Usage, bool) {
	t.Helper()
	resp, err := c.ListPackageUsersWithResponse(t.Context(), purl, &gen.ListPackageUsersParams{})
	if err != nil || resp.JSON200 == nil {
		t.Fatalf("package users %s: %v %s", purl, err, resp.Body)
	}
	for _, u := range resp.JSON200.Items {
		if u.Project.Path == project {
			return u, true
		}
	}
	return gen.Usage{}, false
}
