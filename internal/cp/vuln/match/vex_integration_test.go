//go:build integration

package match_test

import (
	"errors"
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

// TestVEX: a statement on one ID of a vulnerability applies to its
// finding whatever ID OSV reported, hides it from reports by default,
// shows in policy facts, and has the versions decided again; revoking
// undoes all of it. A report's statements replace the source's own.
func TestVEX(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	vs := e.seen("1.0.0", "2.0.0")
	e.publishAs("GHSA-1", []string{"CVE-1"}, "3.0.0", false)
	if err := e.m.Advisory(ctx, "GHSA-1"); err != nil {
		t.Fatal(err)
	}
	e.considered = nil
	s, err := e.m.AddVEX(ctx, "admin", vuln.VEX{
		Advisory: "CVE-1", Package: "pkg:npm/left-pad", Versions: "vers:npm/<2.0.0", Status: vuln.VEXNotAffected,
		Justification: "vulnerable_code_not_in_execute_path", Author: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.considered) != 1 || len(e.considered[0]) != 1 || e.considered[0][0] != vs[0].ID {
		t.Errorf("decided again %v, want 1.0.0's", e.considered)
	}
	shown := func(f vuln.Filter) map[string]vuln.Report {
		t.Helper()
		rs, _, err := e.vulns.Findings(ctx, f, vuln.Page{})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]vuln.Report{}
		for _, r := range rs {
			out[r.Version] = r
		}
		return out
	}
	if got := shown(vuln.Filter{}); len(got) != 1 || got["2.0.0"].VEX != nil {
		t.Errorf("default report: %+v", got)
	}
	if got := shown(vuln.Filter{NotAffected: true}); got["1.0.0"].VEX == nil || got["1.0.0"].VEX.ID != s.ID {
		t.Errorf("with not_affected: %+v", got)
	}
	facts, err := e.vulns.OpenAdvisories(ctx, []int64{vs[0].ID, vs[1].ID})
	if err != nil {
		t.Fatal(err)
	}
	if facts[vs[0].ID][0].VEX != vuln.VEXNotAffected || facts[vs[1].ID][0].VEX != "" {
		t.Errorf("facts %+v", facts)
	}

	if _, err := e.m.RevokeVEX(ctx, "admin", s.ID, "bob"); err != nil {
		t.Fatal(err)
	}
	if got := shown(vuln.Filter{}); len(got) != 2 {
		t.Errorf("after revoking: %+v", got)
	}
	if _, err := e.m.RevokeVEX(ctx, "admin", s.ID, "bob"); !errors.Is(err, vuln.ErrInvalidVEX) {
		t.Errorf("revoked twice: %v", err)
	}
	if _, err := e.m.RevokeVEX(ctx, "admin", "vex_01KD0000000000000000000000", "bob"); !errors.Is(err, vuln.ErrNotFound) {
		t.Errorf("no such statement: %v", err)
	}
	if _, err := e.m.AddVEX(ctx, "admin", vuln.VEX{Advisory: "CVE-1", Package: "pkg:npm/left-pad", Status: vuln.VEXNotAffected, Author: "alice"}); !errors.Is(err, vuln.ErrInvalidVEX) {
		t.Errorf("not_affected without a reason: %v", err)
	}
	reportedStatements(e)
}

// reportedStatements: a CycloneDX analysis is a statement of its source;
// the same report again changes nothing, a different analysis replaces it.
func reportedStatements(e *env) {
	t, ctx := e.t, e.t.Context()
	t.Helper()
	cdx := func(state string) []byte {
		return []byte(`{"bomFormat":"CycloneDX","components":[{"bom-ref":"a","purl":"pkg:npm/left-pad@2.0.0"}],
		  "vulnerabilities":[{"id":"CVE-1","affects":[{"ref":"a"}],"analysis":{"state":"` + state + `","detail":"checked"}}]}`)
	}
	for range 2 {
		if _, err := e.m.Ingest(ctx, "admin", "dtrack", "cyclonedx", cdx("not_affected")); err != nil {
			t.Fatal(err)
		}
	}
	all, err := e.m.VEXStatements(ctx, true, "pkg:npm/left-pad")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].Source != "dtrack" || all[0].Author != "dtrack" || all[0].Versions != "2.0.0" || all[0].Status != vuln.VEXNotAffected {
		t.Fatalf("statements after two same reports: %+v", all)
	}
	if _, err := e.m.Ingest(ctx, "admin", "dtrack", "cyclonedx", cdx("exploitable")); err != nil {
		t.Fatal(err)
	}
	active, err := e.m.VEXStatements(ctx, false, "pkg:npm/left-pad")
	if err != nil || len(active) != 1 || active[0].Status != vuln.VEXAffected {
		t.Errorf("active after a new analysis: %+v %v", active, err)
	}
	all, _ = e.m.VEXStatements(ctx, true, "pkg:npm/left-pad")
	if len(all) != 3 || all[1].RevokedBy != "dtrack" {
		t.Errorf("all after a new analysis: %+v", all)
	}
	// A report naming the version without an analysis ends the source's statement.
	if _, err := e.m.Ingest(ctx, "admin", "dtrack", "cyclonedx", []byte(`{"bomFormat":"CycloneDX","components":[{"bom-ref":"a","purl":"pkg:npm/left-pad@2.0.0"}],
	  "vulnerabilities":[{"id":"CVE-1","affects":[{"ref":"a"}]}]}`)); err != nil {
		t.Fatal(err)
	}
	if active, _ := e.m.VEXStatements(ctx, false, "pkg:npm/left-pad"); len(active) != 0 {
		t.Errorf("active after a report without analysis: %+v", active)
	}
}
