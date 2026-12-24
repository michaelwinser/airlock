package vuln_test

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

func TestGroup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		members []vuln.Member
		want    map[string]string
	}{
		{"none", nil, map[string]string{}},
		{
			"aliases of each other",
			[]vuln.Member{
				{FindingID: "f1", IDs: []string{"RUSTSEC-2021-0003", "CVE-2021-25900", "GHSA-43w2-9j62-hq99"}},
				{FindingID: "f2", IDs: []string{"GHSA-43w2-9j62-hq99", "CVE-2021-25900"}},
			},
			map[string]string{"f1": "f1", "f2": "f1"},
		},
		{
			"a shared CVE only",
			[]vuln.Member{
				{FindingID: "f1", IDs: []string{"PYSEC-2019-133", "CVE-2019-11324"}},
				{FindingID: "f2", IDs: []string{"GHSA-mh33-7rrq-662w", "CVE-2019-11324"}},
				{FindingID: "f3", IDs: []string{"GHSA-other"}},
			},
			map[string]string{"f1": "f1", "f2": "f1", "f3": "f3"},
		},
		{
			// f3 links f1 and f2, which share nothing: one group, keyed by
			// the oldest.
			"transitive",
			[]vuln.Member{
				{FindingID: "f1", IDs: []string{"A", "CVE-1"}},
				{FindingID: "f2", IDs: []string{"B", "CVE-2"}},
				{FindingID: "f3", IDs: []string{"C", "CVE-2", "CVE-1"}},
			},
			map[string]string{"f1": "f1", "f2": "f1", "f3": "f1"},
		},
		{
			"younger groups merge into the oldest",
			[]vuln.Member{
				{FindingID: "f1", IDs: []string{"A"}},
				{FindingID: "f2", IDs: []string{"B"}},
				{FindingID: "f3", IDs: []string{"C"}},
				{FindingID: "f4", IDs: []string{"D", "C", "B"}},
			},
			map[string]string{"f1": "f1", "f2": "f2", "f3": "f2", "f4": "f2"},
		},
	} {
		if got := vuln.Group(tc.members); !maps.Equal(got, tc.want) {
			t.Errorf("%s: Group = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestMerge(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	score := 9.8
	rustsec := vuln.Report{
		Finding: vuln.Finding{ID: "f1", AdvisoryID: "RUSTSEC-2021-0003", VersionID: 7, Package: "pkg:cargo/smallvec", Version: "1.6.0"},
		State:   vuln.StateOpen, FirstSeen: t0.Add(time.Hour), FixedIn: "1.6.1",
		Advisory: vuln.AdvisorySummary{ID: "RUSTSEC-2021-0003", Summary: "Buffer overflow in SmallVec::insert_many", Severity: vuln.SeverityCritical, Aliases: []string{"CVE-2021-25900", "GHSA-43w2-9j62-hq99"}},
	}
	ghsa := vuln.Report{
		Finding: vuln.Finding{ID: "f2", AdvisoryID: "GHSA-43w2-9j62-hq99", VersionID: 7, Package: "pkg:cargo/smallvec", Version: "1.6.0"},
		State:   vuln.StateOpen, FirstSeen: t0,
		Advisory: vuln.AdvisorySummary{ID: "GHSA-43w2-9j62-hq99", Summary: "Buffer overflow in SmallVec::insert_many", Severity: vuln.SeverityCritical, CVSS: &score, Aliases: []string{"CVE-2021-25900"}},
	}

	got := vuln.Merge("g1", []vuln.Report{rustsec, ghsa})
	// GHSA is as severe and has a summary, and has a CVSS score.
	if got.ID != "g1" || got.Advisory.ID != "GHSA-43w2-9j62-hq99" || got.State != vuln.StateOpen || !got.FirstSeen.Equal(t0) || got.FixedIn != "1.6.1" {
		t.Errorf("Merge = %+v", got)
	}
	if want := []string{"CVE-2021-25900", "RUSTSEC-2021-0003"}; !slices.Equal(got.AlsoKnownAs, want) {
		t.Errorf("AlsoKnownAs = %v, want %v", got.AlsoKnownAs, want)
	}

	// Open beats more severe: the advisory shown still affects the version.
	withdrawn := ghsa
	withdrawn.State, withdrawn.Reason, withdrawn.ResolvedAt = vuln.StateResolved, vuln.ReasonWithdrawn, t0.Add(2*time.Hour)
	withdrawn.Advisory.Severity = vuln.SeverityCritical
	lower := rustsec
	lower.Advisory.Severity = vuln.SeverityHigh
	if got := vuln.Merge("g1", []vuln.Report{lower, withdrawn}); got.Advisory.ID != "RUSTSEC-2021-0003" || got.State != vuln.StateOpen || !got.ResolvedAt.IsZero() || got.Reason != "" {
		t.Errorf("partly resolved: Merge = %+v", got)
	}

	// Resolved once all are; withdrawn only if all were.
	notAffected := rustsec
	notAffected.State, notAffected.Reason, notAffected.ResolvedAt = vuln.StateResolved, vuln.ReasonNotAffected, t0.Add(3*time.Hour)
	got = vuln.Merge("g1", []vuln.Report{notAffected, withdrawn})
	if got.State != vuln.StateResolved || got.Reason != vuln.ReasonNotAffected || !got.ResolvedAt.Equal(t0.Add(3*time.Hour)) {
		t.Errorf("resolved: Merge = %+v", got)
	}
	notAffected.Reason = vuln.ReasonWithdrawn
	if got := vuln.Merge("g1", []vuln.Report{notAffected, withdrawn}); got.Reason != vuln.ReasonWithdrawn {
		t.Errorf("all withdrawn: reason %q", got.Reason)
	}

	// The summary of the vulnerability: another member's own, where the
	// advisory shown has only one made from its details.
	pysec := lower
	pysec.Advisory.ID, pysec.Advisory.Severity, pysec.Advisory.Summary, pysec.Advisory.Untitled = "PYSEC-1", vuln.SeverityCritical, "X is a library.", true
	if got := vuln.Merge("g1", []vuln.Report{pysec, lower}); got.Advisory.ID != "PYSEC-1" || got.Summary != "Buffer overflow in SmallVec::insert_many" {
		t.Errorf("untitled: Merge shows %s, summary %q", got.Advisory.ID, got.Summary)
	}
	if got := vuln.Merge("g1", []vuln.Report{pysec}); got.Summary != "X is a library." {
		t.Errorf("untitled alone: summary %q", got.Summary)
	}

	// One member: as it was, with its aliases.
	if got := vuln.Merge("f1", []vuln.Report{rustsec}); got.Advisory.ID != "RUSTSEC-2021-0003" || !slices.Equal(got.AlsoKnownAs, []string{"CVE-2021-25900", "GHSA-43w2-9j62-hq99"}) {
		t.Errorf("single: Merge = %+v", got)
	}
}

func TestCompareAdvisories(t *testing.T) {
	t.Parallel()
	score := 5.0
	in := []vuln.AdvisorySummary{
		{ID: "PYSEC-1", Severity: vuln.SeverityHigh},
		{ID: "PYSEC-0", Severity: vuln.SeverityHigh, Summary: "from details", Untitled: true},
		{ID: "GHSA-2", Severity: vuln.SeverityHigh, Summary: "s"},
		{ID: "GHSA-3", Severity: vuln.SeverityHigh, Summary: "s", CVSS: &score},
		{ID: "GHSA-1", Severity: vuln.SeverityHigh, Summary: "s"},
		{ID: "GO-1", Severity: vuln.SeverityCritical},
	}
	slices.SortFunc(in, vuln.CompareAdvisories)
	var got []string
	for _, a := range in {
		got = append(got, a.ID)
	}
	if want := []string{"GO-1", "GHSA-3", "GHSA-1", "GHSA-2", "PYSEC-0", "PYSEC-1"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
}
