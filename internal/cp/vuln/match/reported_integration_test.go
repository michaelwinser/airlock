//go:build integration

package match_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

// report is osv-scanner output naming left-pad@<version> with the given
// OSV records, and left-pad@9.9.9 with none.
func report(version string, records ...string) []byte {
	vs := ""
	for i, r := range records {
		if i > 0 {
			vs += ","
		}
		vs += r
	}
	return []byte(`{"results":[{"packages":[
	  {"package":{"name":"left-pad","version":"` + version + `","ecosystem":"npm"},"vulnerabilities":[` + vs + `]},
	  {"package":{"name":"left-pad","version":"9.9.9","ecosystem":"npm"},"vulnerabilities":[]}]}]}`)
}

// TestReported: a report's findings sit beside OSV's, grouped with them
// by alias; a later report resolves what it no longer lists, and never
// touches OSV's findings or OSV's advisory record.
func TestReported(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	e.seen("1.0.0")
	e.publishAs("GHSA-1", []string{"CVE-1"}, "1.1.0", false)
	if err := e.m.Advisory(ctx, "GHSA-1"); err != nil {
		t.Fatal(err)
	}
	e.took("created 1.0.0 ;")

	// The scanner reports CVE-1 (OSV's GHSA-1 by alias), and INT-1, which
	// OSV does not have; and names 9.9.9, which the catalog did not have.
	got, err := e.m.Ingest(ctx, "admin", "trivy", "osv", report("1.0.0",
		`{"id":"CVE-1","summary":"from the scanner","database_specific":{"severity":"HIGH"}}`,
		`{"id":"INT-1","summary":"only the scanner knows","database_specific":{"severity":"LOW"}}`,
		`{"id":"GHSA-1","summary":"the scanner's copy of GHSA-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got != (vuln.Ingested{Versions: 2, Opened: 3}) {
		t.Errorf("ingested %+v", got)
	}
	e.took("created 1.0.0 ;") // INT-1's group opened; CVE-1 and GHSA-1 joined OSV's open group.
	checkFirstReport(e)

	// The next report no longer lists INT-1 or CVE-1: they resolve. OSV's
	// finding stays open, so its group does too.
	got, err = e.m.Ingest(ctx, "admin", "trivy", "osv", report("1.0.0", `{"id":"GHSA-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got != (vuln.Ingested{Versions: 2, Resolved: 2}) {
		t.Errorf("second report %+v", got)
	}
	e.took("resolved 1.0.0 not_affected;")
	open, _, err := e.vulns.Findings(ctx, vuln.Filter{}, vuln.Page{})
	if err != nil || len(open) != 1 || !slices.Contains(open[0].Sources, vuln.SourceOSV) {
		t.Errorf("open after the second report: %+v %v", open, err)
	}

	for name, c := range map[string]struct{ source, format string }{
		"osv as a source": {"osv", "osv"},
		"bad source":      {"Trivy!", "osv"},
		"bad format":      {"trivy", "spdx"},
	} {
		if _, err := e.m.Ingest(ctx, "admin", c.source, c.format, report("1.0.0")); !errors.Is(err, vuln.ErrInvalidReport) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// checkFirstReport: two groups, INT-1's of trivy alone, and OSV's with
// trivy's CVE-1 and GHSA-1 in it; OSV's record of GHSA-1 is kept.
func checkFirstReport(e *env) {
	t, ctx := e.t, e.t.Context()
	t.Helper()
	all, _, err := e.vulns.Findings(ctx, vuln.Filter{}, vuln.Page{})
	if err != nil || len(all) != 2 {
		t.Fatalf("findings %+v %v", all, err)
	}
	for _, r := range all {
		ids := append([]string{r.Advisory.ID}, r.AlsoKnownAs...)
		switch {
		case r.Advisory.ID == "INT-1":
			if !slices.Equal(r.Sources, []string{"trivy"}) || r.Advisory.Severity != vuln.SeverityLow {
				t.Errorf("INT-1: %+v", r)
			}
		case !slices.Equal(r.Sources, []string{"osv", "trivy"}) || !slices.Contains(ids, "CVE-1") || !slices.Contains(ids, "GHSA-1"):
			t.Errorf("OSV's group: %+v", r)
		}
	}
	if _, rs, ok, err := e.vulns.Advisory(ctx, "GHSA-1"); err != nil || !ok || len(rs) != 1 {
		t.Errorf("GHSA-1: %v %v %+v", ok, err, rs)
	}
	var doc string
	if err := e.pool.QueryRow(ctx, "SELECT COALESCE(doc->>'summary', '') FROM vuln.advisories WHERE id = 'GHSA-1'").Scan(&doc); err != nil || doc == "the scanner's copy of GHSA-1" {
		t.Errorf("OSV's record of GHSA-1: %q %v", doc, err)
	}
	only, _, err := e.vulns.Findings(ctx, vuln.Filter{Source: vuln.SourceOSV}, vuln.Page{})
	if err != nil || len(only) != 1 {
		t.Errorf("source osv: %+v %v", only, err)
	}
}
