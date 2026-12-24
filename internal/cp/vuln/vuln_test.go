package vuln_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

const ghsa = `{
  "id": "GHSA-xxxx-yyyy-zzzz", "modified": "2026-12-20T10:00:00Z", "published": "2026-12-01T00:00:00Z",
  "aliases": ["CVE-2026-1234"], "summary": "Prototype pollution",
  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
  "affected": [
    {"package": {"ecosystem": "npm", "name": "@scope/pkg"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}]},
    {"package": {"ecosystem": "PyPI", "name": "Some_Package"}},
    {"package": {"ecosystem": "Maven", "name": "org.x:y"}},
    {"package": {"ecosystem": "npm", "name": "@scope/pkg"}}
  ]
}`

func TestParseOSV(t *testing.T) {
	t.Parallel()
	a, err := vuln.ParseOSV([]byte(ghsa))
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != "GHSA-xxxx-yyyy-zzzz" || !a.Modified.Equal(time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)) || !a.Withdrawn.IsZero() {
		t.Errorf("parsed %+v", a)
	}
	if a.Severity != vuln.SeverityCritical || a.CVSS == nil || *a.CVSS != 9.8 {
		t.Errorf("severity %s %v", a.Severity, a.CVSS)
	}
	// Maven is outside the day-one ecosystems; duplicates collapse; PyPI is PEP 503 normalized.
	if want := []string{"pkg:npm/%40scope/pkg", "pkg:pypi/some-package"}; !slices.Equal(a.Packages, want) {
		t.Errorf("packages %q, want %q", a.Packages, want)
	}
	w, err := vuln.ParseOSV([]byte(`{"id":"MAL-1","modified":"2026-12-21T00:00:00Z","withdrawn":"2026-12-21T00:00:00Z","database_specific":{"severity":"HIGH"}}`))
	if err != nil || w.Withdrawn.IsZero() || w.Severity != vuln.SeverityHigh || w.CVSS != nil {
		t.Errorf("withdrawn: %+v, %v", w, err)
	}
}

func TestParseOSVRejects(t *testing.T) {
	t.Parallel()
	for _, in := range []string{``, `[]`, `{"id":"X"}`, `{"modified":"2026-12-21T00:00:00Z"}`, `{"id":"X","modified":"yesterday"}`} {
		if _, err := vuln.ParseOSV([]byte(in)); !errors.Is(err, vuln.ErrInvalid) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func FuzzParseOSV(f *testing.F) {
	f.Add([]byte(ghsa))
	f.Fuzz(func(t *testing.T, in []byte) {
		a, err := vuln.ParseOSV(in)
		if err != nil {
			return
		}
		if a.ID == "" || a.Modified.IsZero() || !slices.IsSorted(a.Packages) {
			t.Fatalf("accepted %+v", a)
		}
	})
}
