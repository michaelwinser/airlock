//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// TestVEX: a rule that ignores not_affected advisories lets a version
// through once a VEX statement says it is not affected, and refuses it
// again when the statement is revoked; reports hide the finding while the
// statement is in force (DESIGN §7.6).
func TestVEX(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("publishes a package to the fixture registry")
	}
	ns := time.Now().UnixNano()
	name := fmt.Sprintf("airlock-fixture-vex-%d", ns)
	purl := "pkg:npm/" + name
	path := "/npm/" + name + "/-/" + name + "-1.0.0.tgz"
	advisory := fmt.Sprintf("INT-VEX-%d", ns)
	publishNPM(t, name, "1.0.0")
	waitOK(t, path, time.Now())
	applyPolicy(t, fmt.Sprintf("e2e-vex-%d", ns), `  rules:
    - name: deny-critical-affected
      when: 'pkg.name.startsWith("airlock-fixture-vex-") && advisories.exists(a, a.severity == "critical" && a.vex != "not_affected")'
      effect: deny
      mode: enforce
`)
	c := cpClient(t)
	body := `{"results":[{"packages":[{"package":{"name":"` + name + `","version":"1.0.0","ecosystem":"npm"},"vulnerabilities":[{"id":"` +
		advisory + `","database_specific":{"severity":"CRITICAL"}}]}]}]}`
	r, err := c.IngestFindingsWithBodyWithResponse(t.Context(), &gen.IngestFindingsParams{Source: "e2e-scanner", Format: gen.IngestFindingsParamsFormatOsv},
		"application/octet-stream", bytes.NewReader([]byte(body)))
	if err != nil || r.JSON200 == nil {
		t.Fatalf("ingest: %v %s", err, r.Body)
	}
	waitRefused(t, path, "deny-critical-affected", time.Now())

	detail := "the e2e test never calls it"
	added, err := c.AddVEXWithResponse(t.Context(), gen.VEXCreate{Advisory: advisory, Purl: purl + "@1.0.0", Status: gen.VEXCreateStatusNotAffected, Detail: &detail, By: "e2e"})
	if err != nil || added.JSON201 == nil {
		t.Fatalf("add VEX: %v %s", err, added.Body)
	}
	waitOK(t, path, time.Now())
	shown := func(notAffected gen.ListFindingsParamsNotAffected) []gen.Finding {
		t.Helper()
		l, err := c.ListFindingsWithResponse(t.Context(), &gen.ListFindingsParams{Package: &purl, NotAffected: &notAffected})
		if err != nil || l.JSON200 == nil {
			t.Fatalf("findings: %v %s", err, l.Body)
		}
		return l.JSON200.Items
	}
	if got := shown(gen.Hide); len(got) != 0 {
		t.Errorf("not_affected finding listed by default: %+v", got)
	}
	if got := shown(gen.Show); len(got) != 1 || got[0].Vex == nil || got[0].Vex.Id != added.JSON201.Id {
		t.Errorf("with not_affected=show: %+v", got)
	}

	revoked, err := c.RevokeVEXWithResponse(t.Context(), added.JSON201.Id, gen.VEXRevoke{By: "e2e"})
	if err != nil || revoked.JSON200 == nil || revoked.JSON200.State != gen.VEXStatementStateRevoked {
		t.Fatalf("revoke VEX: %v %s", err, revoked.Body)
	}
	waitRefused(t, path, "deny-critical-affected", time.Now())
}
