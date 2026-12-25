package policy

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/shared/rules"
)

func TestStarterPolicy(t *testing.T) {
	src, err := os.ReadFile("../../../deploy/examples/policy/starter.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := ParseDocument("starter", string(src))
	if err != nil {
		t.Fatalf("ParseDocument: %v", err)
	}
	both := []string{rules.StageAdmission, rules.StageContinuous}
	want := []rules.Rule{
		{ID: "starter/deny-malware", When: `advisories.exists(a, a.id.startsWith("MAL-") && !a.withdrawn)`, Effect: "deny", Mode: "enforce", Stages: both},
		{ID: "starter/deny-critical", When: `advisories.exists(a, a.severity == "critical")`, Effect: "deny", Mode: "monitor", Stages: both},
		{ID: "starter/cooldown", When: `!pkg.firstParty`, Effect: "require", Mode: "enforce", Stages: both, Age: rules.Duration(72 * time.Hour)},
	}
	if d := cmp.Diff(want, doc.Rules); d != "" {
		t.Errorf("rules (-want +got):\n%s", d)
	}
	if doc.FailMode != FailClosed || doc.Source != string(src) {
		t.Errorf("fail mode %q, source kept: %v", doc.FailMode, doc.Source == string(src))
	}
}

func TestParseDocumentDefaults(t *testing.T) {
	doc, err := ParseDocument("p", "apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n    - {name: r, effect: deny, stage: admission}\n")
	if err != nil {
		t.Fatal(err)
	}
	r := doc.Rules[0]
	if doc.FailMode != FailClosed || r.Mode != rules.ModeMonitor || !cmp.Equal(r.Stages, []string{"admission"}) || r.ID != "p/r" {
		t.Errorf("defaults: fail mode %q, rule %+v; want closed, monitor, admission only, p/r", doc.FailMode, r)
	}
}

func TestParseDocumentRefuses(t *testing.T) {
	const head = "apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n"
	tests := map[string][]string{
		"apiVersion: v2\nkind: Thing\n":                                                            {"apiVersion", "kind"},
		"apiVersion: airlock/v1\nkind: Policy\nmetadata: {name: other}\n":                          {"metadata.name"},
		"apiVersion: airlock/v1\nkind: Policy\nspec: {scope: {projects: [a]}}\n":                   {"M11"},
		"apiVersion: airlock/v1\nkind: Policy\nspec: {failMode: maybe}\n":                          {"failMode"},
		"apiVersion: airlock/v1\nkind: Policy\nspec: {rulez: []}\n":                                {"rulez"},
		head + "    - {name: a, effect: deny, mode: sometimes}\n":                                  {"rule a: mode"},
		head + "    - {name: a, effect: allow}\n":                                                  {"rule a: effect"},
		head + "    - {name: a, effect: deny, stage: build}\n":                                     {"stage \"build\""},
		head + "    - {name: a, effect: deny, when: 'pkg.nme == \"x\"'}\n":                         {"p/a", "nme"},
		head + "    - {name: a, effect: require, require: {scan: {analyzer: x}}}\n":                {"require.scan.analyzer", "needs scanner"},
		head + "    - {name: a, effect: require, require: {scan: {scanner: Clam}}}\n":              {"require.scan.scanner"},
		head + "    - {name: a, effect: require, require: {scan: {scanner: c, valid_for: 30s}}}\n": {"valid_for"},
		head + "    - {name: a, effect: require, require: {scan: {scanner: c}, age: 3d}}\n":        {"own rule"},
		head + "    - {name: a, effect: require, require: {scan: clamav}}\n":                       {"require.scan: want"},
		head + "    - {name: a, effect: require, require: {provenance: {}}}\n":                     {"M8"},
		head + "    - {name: a, effect: require, require: {age: 3d, approval: {}}}\n":              {"own rule"},
		head + "    - {name: a, effect: require, require: {approval: {group: Bad_G}}}\n":           {"group"},
		head + "    - {name: a, effect: require, require: {approval: {team: x}}}\n":                {"want only group"},
		head + "    - {name: a, effect: require, require: {}}\n":                                   {"require.approval"},
		head + "    - {name: a, effect: require, require: {age: 1w}}\n":                            {"require.age"},
		head + "    - {name: a, effect: require, require: {age: 0}}\n":                             {"require.age"},
		head + "    - {name: a, effect: require, when: 'pkg.name == \"x\"', require: {age: 3d}}\n": {"only pkg.ecosystem"},
		head + "    - {name: a, effect: deny, require: {age: 3d}}\n":                               {"only for effect: require"},
		head + "    - {name: a, effect: deny}\n    - {name: a, effect: deny}\n":                    {"used twice"},
		head + "    - {name: Bad_Name, effect: deny}\n":                                            {"Bad_Name"},
		"apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules: [\n":                                {"yaml"},
	}
	for src, want := range tests {
		_, err := ParseDocument("p", src)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseDocument(%q) = %v; want ErrInvalid", src, err)
			continue
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("ParseDocument(%q) = %q; want it to mention %q", src, err, w)
			}
		}
	}
	if _, err := ParseDocument("Not A Name", "apiVersion: airlock/v1\nkind: Policy\n"); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad policy name: %v", err)
	}
}

func TestApprovalRule(t *testing.T) {
	src := "apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n" +
		"    - {name: new-pkg, when: 'pkg.name.startsWith(\"x\")', effect: require, require: {approval: {group: security}}, mode: enforce}\n" +
		"    - {name: any, effect: require, require: {approval: {}}}\n"
	doc, err := ParseDocument("p", src)
	if err != nil {
		t.Fatal(err)
	}
	if r := doc.Rules[0]; !r.Requires() || r.Refuses() || r.Approval.Group != "security" || r.Age != 0 {
		t.Errorf("rule 0 = %+v", r)
	}
	if r := doc.Rules[1]; !r.Requires() || r.Approval.Group != "" || r.Mode != rules.ModeMonitor {
		t.Errorf("rule 1 = %+v", r)
	}
}

func TestScanRule(t *testing.T) {
	src := "apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n" +
		"    - {name: scanned, effect: require, require: {scan: {scanner: clamav, valid_for: 30d}}, mode: enforce}\n" +
		"    - {name: forever, effect: require, require: {scan: {scanner: sandbox}}}\n"
	doc, err := ParseDocument("p", src)
	if err != nil {
		t.Fatal(err)
	}
	if r := doc.Rules[0]; !r.Scans() || r.Requires() || r.Refuses() || r.Age != 0 || *r.Scan != (rules.Scan{Scanner: "clamav", ValidFor: rules.Duration(30 * 24 * time.Hour)}) {
		t.Errorf("rule 0 = %+v", r)
	}
	if r := doc.Rules[1]; !r.Scans() || r.Scan.ValidFor != 0 || r.Mode != rules.ModeMonitor {
		t.Errorf("rule 1 = %+v", r)
	}
}

func FuzzParseDocument(f *testing.F) {
	src, _ := os.ReadFile("../../../deploy/examples/policy/starter.yaml")
	f.Add(string(src))
	f.Add("apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n    - {name: a, effect: require, require: {age: 3d}}\n")
	f.Add("apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n    - {name: a, effect: require, require: {approval: {group: g}}}\n")
	f.Fuzz(func(t *testing.T, s string) {
		doc, err := ParseDocument("p", s)
		if err != nil && !errors.Is(err, ErrInvalid) {
			t.Fatalf("error %v does not wrap ErrInvalid", err)
		}
		if err == nil {
			for _, r := range doc.Rules {
				if _, err := rules.Compile(r); err != nil {
					t.Fatalf("accepted rule %s does not compile: %v", r.ID, err)
				}
			}
		}
	})
}
