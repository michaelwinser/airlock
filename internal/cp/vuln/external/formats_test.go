package external_test

import (
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/external"
)

const vdr = `{"bomFormat":"CycloneDX","specVersion":"1.5",
 "components":[{"bom-ref":"c1","purl":"pkg:npm/lodash@4.17.20"},
   {"bom-ref":"c2","purl":"pkg:pypi/Django@4.2.0","components":[{"bom-ref":"c3","purl":"pkg:cargo/time@0.1.0"}]},
   {"bom-ref":"c4","purl":"pkg:maven/org.x/y@1"}],
 "vulnerabilities":[
   {"id":"CVE-2021-23337","description":"Command injection in lodash.","references":[{"id":"GHSA-35jh-r3h4-6jhm"}],
    "ratings":[{"severity":"medium","score":5},{"score":7.2,"method":"CVSSv31","vector":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
    "affects":[{"ref":"c1"},{"ref":"c4"}]},
   {"id":"CVE-2020-26137","ratings":[{"severity":"low"}],"affects":[{"ref":"c3"}],
    "analysis":{"state":"not_affected","justification":"code_not_reachable","detail":"we never call it"}},
   {"id":"INT-9","affects":[{"ref":"pkg:gem/rack@2.0.0"}],"analysis":{"state":"exploitable"}}]}`

func TestCycloneDX(t *testing.T) {
	t.Parallel()
	r, err := external.Parse(external.FormatCycloneDX, []byte(vdr), at)
	if err != nil {
		t.Fatal(err)
	}
	// Nested components count; maven does not; an affects purl outside the
	// components is named too.
	if len(r.Versions) != 4 {
		t.Errorf("versions %+v", r.Versions)
	}
	// CVE-2020-26137 is analyzed as not affecting time 0.1.0: a statement,
	// not a finding.
	if len(r.Findings) != 2 {
		t.Fatalf("findings %+v", r.Findings)
	}
	byID := map[string]external.Finding{}
	for _, f := range r.Findings {
		byID[f.Advisory.ID] = f
	}
	lodash := byID["CVE-2021-23337"]
	if lodash.Package != "pkg:npm/lodash" || lodash.Advisory.Severity != vuln.SeverityHigh || len(lodash.Advisory.Aliases) != 1 ||
		lodash.Advisory.Summarize().Summary != "Command injection in lodash." {
		t.Errorf("lodash %+v", lodash)
	}
	if byID["INT-9"].Package != "pkg:gem/rack" {
		t.Errorf("INT-9 %+v", byID["INT-9"])
	}
	if len(r.Statements) != 2 {
		t.Fatalf("statements %+v", r.Statements)
	}
	for _, st := range r.Statements {
		switch st.Advisory {
		case "CVE-2020-26137":
			if st.Package != "pkg:cargo/time" || st.Status != vuln.VEXNotAffected || st.Justification != "code_not_reachable" || st.Detail != "we never call it" {
				t.Errorf("statement %+v", st)
			}
		case "INT-9":
			if st.Status != vuln.VEXAffected {
				t.Errorf("statement %+v", st)
			}
		}
	}
	if _, err := external.Parse(external.FormatCycloneDX, []byte(`{"bomFormat":"SPDX"}`), at); err == nil {
		t.Error("a document that is not CycloneDX was read")
	}
}

const sarifLog = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"scanner","rules":[
   {"id":"CVE-2021-23337","shortDescription":{"text":"Command injection in lodash"},"properties":{"security-severity":"9.1"}},
   {"id":"CVE-2-LOW","shortDescription":{"text":"minor"}}]}},
 "results":[
   {"ruleId":"CVE-2021-23337","level":"error","message":{"text":"lodash 4.17.20 is vulnerable"},"properties":{"purl":"pkg:npm/lodash@4.17.20"}},
   {"ruleId":"CVE-2-LOW","level":"note","message":{"text":"x"},"locations":[{"logicalLocations":[{"fullyQualifiedName":"pkg:golang/golang.org/x/text@v0.3.0"}]}]},
   {"ruleId":"CVE-3","level":"error","message":{"text":"no package"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"go.sum"}}}]}]}]}`

func TestSARIF(t *testing.T) {
	t.Parallel()
	r, err := external.Parse(external.FormatSARIF, []byte(sarifLog), at)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 2 || len(r.Versions) != 2 {
		t.Fatalf("report %+v", r)
	}
	for _, f := range r.Findings {
		switch f.Advisory.ID {
		case "CVE-2021-23337":
			if f.Package != "pkg:npm/lodash" || f.Advisory.Severity != vuln.SeverityCritical || f.Advisory.Summary != "Command injection in lodash" {
				t.Errorf("lodash %+v", f)
			}
		case "CVE-2-LOW":
			if f.Package != "pkg:golang/golang.org/x/text" || f.Version.Version != "v0.3.0" || f.Advisory.Severity != vuln.SeverityLow {
				t.Errorf("x/text %+v", f)
			}
		}
	}
	if _, err := external.Parse(external.FormatSARIF, []byte(`{"version":"2.0.0"}`), at); err == nil {
		t.Error("SARIF 2.0.0 was read")
	}
}
