package rules

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func facts(advisories ...Advisory) Facts {
	return Facts{
		Package:    Package{PURL: "pkg:npm/left-pad", Ecosystem: "npm", Name: "left-pad"},
		Version:    Version{Version: "1.3.0", PURL: "pkg:npm/left-pad@1.3.0"},
		Advisories: advisories,
		Now:        now,
	}
}

// published is facts() for a version published at at, on 2026-12-24.
func published(at time.Time) Facts {
	f := facts()
	f.Version.Published, f.Now = at, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	return f
}

func compile(t *testing.T, when string) *Compiled {
	t.Helper()
	c, err := Compile(Rule{ID: "p/r", When: when, Effect: EffectDeny, Mode: ModeEnforce, Stages: []string{StageAdmission}})
	if err != nil {
		t.Fatalf("Compile(%q): %v", when, err)
	}
	return c
}

func TestMatch(t *testing.T) {
	mal := Advisory{ID: "MAL-2026-1", Severity: "critical"}
	cve := Advisory{ID: "GHSA-x", Aliases: []string{"CVE-2026-1"}, Severity: "high", CVSS: 8.1}
	cveNotAffected := cve
	cveNotAffected.VEX = "not_affected"
	tests := []struct {
		when string
		f    Facts
		want bool
	}{
		{"", facts(), true},
		{`advisories.exists(a, a.id.startsWith("MAL-") && !a.withdrawn)`, facts(mal), true},
		{`advisories.exists(a, a.id.startsWith("MAL-"))`, facts(cve), false},
		{`advisories.exists(a, a.severity == "critical")`, facts(), false},
		{`advisories.exists(a, a.cvss >= 8.0)`, facts(cve), true},
		{`advisories.exists(a, "CVE-2026-1" in a.aliases)`, facts(cve), true},
		// VEX (DESIGN §7.6): a rule ignores not-affected advisories only if it says so.
		{`advisories.exists(a, a.severity == "high")`, facts(cveNotAffected), true},
		{`advisories.exists(a, a.severity == "high" && a.vex != "not_affected")`, facts(cveNotAffected), false},
		{`advisories.exists(a, a.severity == "high" && a.vex != "not_affected")`, facts(cve), true},
		{`pkg.ecosystem == "npm" && pkg.name == "left-pad" && version.version == "1.3.0"`, facts(), true},
		{`!pkg.firstParty`, facts(), true},
		{`version.purl.endsWith("@1.3.0")`, facts(), true},
		{`now > timestamp("2026-01-01T00:00:00Z")`, facts(), true},
		{`size(advisories) == 0`, facts(), true},
		{`version.published == timestamp("1970-01-01T00:00:00Z")`, facts(), true}, // Unknown: CEL's zero timestamp.
		{`now - version.published < duration("72h")`, published(time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)), true},
		{`version.published < timestamp("2020-01-01T00:00:00Z")`, published(time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)), false},
	}
	for _, tt := range tests {
		got, err := compile(t, tt.when).Match(tt.f)
		if err != nil || got != tt.want {
			t.Errorf("Match(%q) = %v, %v; want %v", tt.when, got, err, tt.want)
		}
	}
}

func TestCompileRefuses(t *testing.T) {
	for when, want := range map[string]string{
		`pkg.owner == "acme"`:     "owner",     // no such field
		`pkg.name`:                "not bool",  // wrong type
		`advisories.exists(a,`:    "Syntax",    // parse error
		`principal.project == ""`: "principal", // no identity at admission (M11)
	} {
		_, err := Compile(Rule{ID: "p/r", When: when})
		if !errors.Is(err, ErrRule) || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "p/r") {
			t.Errorf("Compile(%q) = %v; want an ErrRule naming p/r and mentioning %q", when, err, want)
		}
	}
}

func TestForEcosystem(t *testing.T) {
	for when, want := range map[string]map[string]bool{
		``:                                 {"npm": true, "gem": true},
		`!pkg.firstParty`:                  {"npm": true},
		`pkg.ecosystem in ["npm", "pypi"]`: {"npm": true, "pypi": true, "gem": false},
		`pkg.ecosystem != "golang"`:        {"golang": false, "cargo": true},
	} {
		c := compile(t, when)
		for eco, w := range want {
			if got, err := c.ForEcosystem(eco); err != nil || got != w {
				t.Errorf("ForEcosystem(%q, %s) = %v, %v; want %v", when, eco, got, err, w)
			}
		}
	}
	for _, when := range []string{`pkg.name == "x"`, `size(advisories) == 0`, `pkg.ecosystem == "npm" && version.version == "1"`} {
		if _, err := compile(t, when).ForEcosystem("npm"); !errors.Is(err, ErrRule) {
			t.Errorf("ForEcosystem(%q) = %v; want ErrRule (depends on more than the ecosystem)", when, err)
		}
	}
}

func TestDecide(t *testing.T) {
	mk := func(id, when, mode string, stages ...string) *Compiled {
		c, err := Compile(Rule{ID: id, When: when, Effect: EffectDeny, Mode: mode, Stages: stages})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	age, err := Compile(Rule{ID: "p/cooldown", Effect: EffectRequire, Mode: ModeEnforce, Stages: []string{StageAdmission}, Age: Duration(72 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	rules := []*Compiled{
		mk("p/malware", `advisories.exists(a, a.id.startsWith("MAL-"))`, ModeEnforce, StageAdmission, StageContinuous),
		mk("p/critical", `advisories.exists(a, a.severity == "critical")`, ModeMonitor, StageAdmission, StageContinuous),
		mk("p/continuous-only", `true`, ModeEnforce, StageContinuous),
		age,
	}
	crit := Advisory{ID: "GHSA-c", Severity: "critical"}
	mal := Advisory{ID: "MAL-1", Severity: "critical"}

	if got := Decide(rules, StageAdmission, facts()); got.State != Allowed || got.Shadow != Allowed || len(got.Matches) != 0 {
		t.Errorf("no advisories: %+v; want allowed, nothing matched", got)
	}
	got := Decide(rules, StageAdmission, facts(crit))
	want := Outcome{State: Allowed, Shadow: Denied, Matches: []Match{{Rule: "p/critical", Mode: ModeMonitor, Effect: EffectDeny, Evidence: []string{"GHSA-c"}}}}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("monitor rule (-want +got):\n%s", d)
	}
	got = Decide(rules, StageAdmission, facts(mal, crit))
	if got.State != Denied || got.Shadow != Denied || len(got.Matches) != 2 {
		t.Errorf("malware: %+v; want denied by both rules", got)
	}
	if r := got.Reason(); r != "denied by policy: rule p/malware (MAL-1)" {
		t.Errorf("Reason() = %q", r)
	}
	if got := Decide(rules, StageContinuous, facts()); got.State != Denied {
		t.Errorf("continuous stage: %+v; want the continuous-only rule to deny", got)
	}
}

func TestDecideApproval(t *testing.T) {
	both := []string{StageAdmission, StageContinuous}
	mk := func(r Rule) *Compiled {
		t.Helper()
		r.Stages = both
		c, err := Compile(r)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	rs := []*Compiled{
		mk(Rule{ID: "p/malware", When: `advisories.exists(a, a.id.startsWith("MAL-"))`, Effect: EffectDeny, Mode: ModeEnforce}),
		// As a snapshot carries it: effect deny, with approval.
		mk(Rule{ID: "p/approve", When: `pkg.name == "new"`, Effect: EffectDeny, Mode: ModeEnforce, Approval: &Approval{Group: "sec"}}),
		mk(Rule{ID: "p/watch", When: `pkg.name == "watched"`, Effect: EffectRequire, Mode: ModeMonitor, Approval: &Approval{}}),
	}
	of := func(name string, as ...Advisory) Facts {
		p, v := FactsOf("pkg:npm/"+name, "1.0.0")
		return Facts{Package: p, Version: v, Advisories: as}
	}
	got := Decide(rs, StageAdmission, of("new"))
	want := Outcome{State: Pending, Shadow: Pending, Matches: []Match{{Rule: "p/approve", Mode: ModeEnforce, Effect: EffectRequire, Evidence: []string{}}}}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("approval rule (-want +got):\n%s", d)
	}
	if r := got.Reason(); r != "pending approval: rule p/approve" {
		t.Errorf("Reason() = %q", r)
	}
	if got := DecideWith(rs, StageAdmission, of("new"), Exemption{Approved: true}); got.State != Allowed || got.Matches[0].Satisfied != SatisfiedApproved {
		t.Errorf("approved: %+v; want allowed, the match satisfied", got)
	}
	if got := Decide(rs, StageAdmission, of("new", Advisory{ID: "MAL-9"})); got.State != Denied || got.Reason() != "denied by policy: rule p/malware (MAL-9)" {
		t.Errorf("deny beats pending: %+v %q", got, got.Reason())
	}
	if got := DecideWith(rs, StageAdmission, of("new", Advisory{ID: "MAL-9"}), Exemption{Approved: true}); got.State != Denied {
		t.Errorf("an approval does not lift a deny: %+v", got)
	}
	if got := DecideWith(rs, StageAdmission, of("new", Advisory{ID: "MAL-9"}), Exemption{Waived: []string{"p/malware"}}); got.State != Pending || got.Matches[0].Satisfied != SatisfiedWaived {
		t.Errorf("waived deny, approval still wanted: %+v", got)
	}
	if got := DecideWith(rs, StageAdmission, of("new"), Exemption{Rejected: true}); got.State != Denied || !got.Matches[0].Rejected ||
		got.Reason() != "denied by policy: rule p/approve (approval denied)" {
		t.Errorf("rejected: %+v %q; want denied by the approval rule", got, got.Reason())
	}
	if got := Decide(rs, StageAdmission, of("watched")); got.State != Allowed || got.Shadow != Pending {
		t.Errorf("monitor approval rule: %+v; want allowed, shadow pending", got)
	}
}

func TestDecideFailsClosed(t *testing.T) {
	c := compile(t, `advisories[0].id == "x"`) // index out of range without advisories
	got := Decide([]*Compiled{c}, StageAdmission, facts())
	if got.State != Denied || len(got.Matches) != 1 || got.Matches[0].Error == "" {
		t.Fatalf("Decide = %+v; want denied, with the evaluation error", got)
	}
	if r := got.Reason(); !strings.Contains(r, "could not be evaluated") {
		t.Errorf("Reason() = %q", r)
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"72h": 72 * time.Hour, "3d": 72 * time.Hour, "0": 0, "30m": 30 * time.Minute} {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "1w", "-3d", "3.5d", "d", "-1h"} {
		if _, err := ParseDuration(in); err == nil {
			t.Errorf("ParseDuration(%q) succeeded; want an error", in)
		}
	}
}

func TestFactsOf(t *testing.T) {
	for in, want := range map[[2]string]Package{
		{"pkg:npm/%40babel/core", "7.0.0"}:      {PURL: "pkg:npm/%40babel/core", Ecosystem: "npm", Name: "@babel/core"},
		{"pkg:golang/github.com/a/b", "v1.0.0"}: {PURL: "pkg:golang/github.com/a/b", Ecosystem: "golang", Name: "github.com/a/b"},
		{"pkg:pypi/requests", "2.0"}:            {PURL: "pkg:pypi/requests", Ecosystem: "pypi", Name: "requests"},
	} {
		p, v := FactsOf(in[0], in[1])
		if p != want || v.Version != in[1] || v.PURL != in[0]+"@"+in[1] {
			t.Errorf("FactsOf(%q, %q) = %+v, %+v", in[0], in[1], p, v)
		}
	}
}

func TestCompileAllStandsInBroken(t *testing.T) {
	rs, errs := CompileAll([]Rule{
		{ID: "p/ok", When: "true", Effect: EffectDeny, Mode: ModeEnforce, Stages: []string{StageAdmission}},
		{ID: "p/new", When: "version.publishedAt > now", Effect: EffectDeny, Mode: ModeEnforce, Stages: []string{StageAdmission}},
	})
	if len(rs) != 2 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "p/new") {
		t.Fatalf("CompileAll = %d rules, errors %v", len(rs), errs)
	}
	out := Decide(rs[1:], StageAdmission, facts())
	if out.State != Denied || out.Matches[0].Error == "" {
		t.Errorf("a rule this side cannot compile: %+v; want denied, with its error", out)
	}
}

func TestEvidenceIsWhatMatched(t *testing.T) {
	rs, _ := CompileAll([]Rule{{ID: "p/mal", When: `advisories.exists(a, a.id.startsWith("MAL-"))`, Effect: EffectDeny, Mode: ModeEnforce, Stages: []string{StageAdmission}}})
	f := facts()
	f.Advisories = []Advisory{{ID: "GHSA-1", Aliases: []string{}}, {ID: "MAL-2", Aliases: []string{}}}
	out := Decide(rs, StageAdmission, f)
	if len(out.Matches) != 1 || len(out.Matches[0].Evidence) != 1 || out.Matches[0].Evidence[0] != "MAL-2" {
		t.Errorf("evidence %+v, want only MAL-2", out.Matches)
	}
}

// TestDecideScan: a scan rule denies when its scanner's latest verdict
// failed, and otherwise leaves the version to the other rules; a waiver
// lifts it.
func TestDecideScan(t *testing.T) {
	t.Parallel()
	r, err := Compile(Rule{
		ID: "p/scan", When: `pkg.ecosystem == "npm"`, Effect: EffectRequire, Mode: ModeEnforce,
		Stages: []string{StageContinuous}, Scan: &Scan{Scanner: "clamav"},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := facts()
	for name, tc := range map[string]struct {
		scans map[string]Scanned
		ex    Exemption
		want  string
	}{
		"no verdict":      {nil, Exemption{}, Allowed},
		"pass":            {map[string]Scanned{"clamav": {Outcome: ScanPass}}, Exemption{}, Allowed},
		"error":           {map[string]Scanned{"clamav": {Outcome: ScanError}}, Exemption{}, Allowed},
		"fail":            {map[string]Scanned{"clamav": {Outcome: ScanFail}}, Exemption{}, Denied},
		"another fails":   {map[string]Scanned{"other": {Outcome: ScanFail}}, Exemption{}, Allowed},
		"fail but waived": {map[string]Scanned{"clamav": {Outcome: ScanFail}}, Exemption{Waived: []string{"p/scan"}}, Allowed},
		"fail, approved":  {map[string]Scanned{"clamav": {Outcome: ScanFail}}, Exemption{Approved: true}, Denied},
	} {
		f.Scans = tc.scans
		out := DecideWith([]*Compiled{r}, StageContinuous, f, tc.ex)
		if out.State != tc.want {
			t.Errorf("%s: %s, want %s", name, out.State, tc.want)
		}
		if tc.want == Denied && (len(out.Matches) != 1 || out.Matches[0].Effect != EffectDeny || out.Matches[0].Evidence[0] != "scan:clamav") {
			t.Errorf("%s: matches %+v", name, out.Matches)
		}
	}
	if out := Decide([]*Compiled{r}, StageAdmission, Facts{Scans: map[string]Scanned{"clamav": {Outcome: ScanFail}}}); out.State != Allowed {
		t.Errorf("at admission, a stage the rule is not in: %s", out.State)
	}
}

// TestRescans: a version needs a scan with no verdict, an error or a pass
// past valid_for; a fail, a fresh pass or a rule that does not match
// needs none, and the next expiry is reported.
func TestRescans(t *testing.T) {
	t.Parallel()
	week := Duration(7 * 24 * time.Hour)
	mk := func(id, when, scanner string, valid Duration) *Compiled {
		c, err := Compile(Rule{ID: id, When: when, Effect: EffectRequire, Mode: ModeMonitor, Stages: []string{StageContinuous}, Scan: &Scan{Scanner: scanner, ValidFor: valid}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	rs := []*Compiled{mk("p/a", "true", "clamav", week), mk("p/b", "true", "clamav", 0), mk("p/c", "false", "other", 0), mk("p/d", "true", "sandbox", 0)}
	f := facts()
	now := f.Now
	f.Scans = map[string]Scanned{"clamav": {Outcome: ScanPass, At: now.Add(-24 * time.Hour)}, "sandbox": {Outcome: ScanError}}
	got, next := Rescans(rs, StageContinuous, f)
	if !cmp.Equal(got, []Rescan{{Scanner: "sandbox", Rule: "p/d"}}) || !next.Equal(now.Add(6*24*time.Hour)) {
		t.Errorf("fresh pass: %+v, next %s", got, next)
	}
	f.Scans["clamav"] = Scanned{Outcome: ScanPass, At: now.Add(-8 * 24 * time.Hour)}
	f.Scans["sandbox"] = Scanned{Outcome: ScanFail}
	if got, next := Rescans(rs, StageContinuous, f); !cmp.Equal(got, []Rescan{{Scanner: "clamav", Rule: "p/a"}}) || !next.IsZero() {
		t.Errorf("expired pass: %+v, next %s", got, next)
	}
	if got, _ := Rescans(rs, StageContinuous, facts()); len(got) != 2 {
		t.Errorf("no verdicts: %+v", got)
	}
}
