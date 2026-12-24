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
		head + "    - {name: a, effect: require, require: {approval: {group: s}}}\n":               {"require.approval comes", "require.age"},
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

func FuzzParseDocument(f *testing.F) {
	src, _ := os.ReadFile("../../../deploy/examples/policy/starter.yaml")
	f.Add(string(src))
	f.Add("apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n    - {name: a, effect: require, require: {age: 3d}}\n")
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
