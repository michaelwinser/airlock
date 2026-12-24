package external_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/external"
)

var at = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

const scannerOut = `{"results":[{"source":{"path":"package-lock.json","type":"lockfile"},"packages":[
 {"package":{"name":"lodash","version":"4.17.20","ecosystem":"npm"},
  "vulnerabilities":[{"id":"GHSA-35jh-r3h4-6jhm","modified":"2024-01-01T00:00:00Z","summary":"Command injection in lodash",
    "aliases":["CVE-2021-23337"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
    "affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}]},
 {"package":{"name":"Django","version":"4.2.0","ecosystem":"PyPI"},"vulnerabilities":[]},
 {"package":{"name":"left-pad","version":"1.0.0","ecosystem":"Packagist"},"vulnerabilities":[{"id":"X-1"}]}
]}]}`

func TestOSVScanner(t *testing.T) {
	t.Parallel()
	r, err := external.Parse(external.FormatOSV, []byte(scannerOut), at)
	if err != nil {
		t.Fatal(err)
	}
	// Django is named with no findings: whatever this source said of it
	// before no longer holds. Packagist is not an ecosystem Airlock governs.
	if len(r.Versions) != 2 || r.Versions[0] != (external.Version{Package: "pkg:npm/lodash", Version: "4.17.20"}) ||
		r.Versions[1] != (external.Version{Package: "pkg:pypi/django", Version: "4.2.0"}) {
		t.Errorf("versions %+v", r.Versions)
	}
	if len(r.Findings) != 1 {
		t.Fatalf("findings %+v", r.Findings)
	}
	a := r.Findings[0].Advisory
	if r.Findings[0].Package != "pkg:npm/lodash" || a.ID != "GHSA-35jh-r3h4-6jhm" || a.Severity != vuln.SeverityHigh ||
		a.Aliases[0] != "CVE-2021-23337" || len(a.Packages) != 0 || !a.Modified.Equal(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("advisory %+v", a)
	}
}

func TestOSVRecords(t *testing.T) {
	t.Parallel()
	raw := `[{"id":"INT-7","summary":"Found by our scanner","database_specific":{"severity":"CRITICAL"},
	  "affected":[{"package":{"purl":"pkg:npm/%40acme/widget"},"versions":["1.0.0","1.0.1"]},
	              {"package":{"ecosystem":"Go","name":"golang.org/x/text"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}]`
	r, err := external.Parse(external.FormatOSV, []byte(raw), at)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 2 || r.Findings[0].Package != "pkg:npm/%40acme/widget" || r.Findings[1].Version.Version != "1.0.1" ||
		r.Findings[0].Advisory.Severity != vuln.SeverityCritical || !r.Findings[0].Advisory.Modified.Equal(at) {
		t.Errorf("findings %+v", r.Findings)
	}
	one := `{"id":"INT-8","affected":[{"package":{"ecosystem":"crates.io","name":"time"},"versions":["0.1.0"]}]}`
	if r, err := external.Parse(external.FormatOSV, []byte(one), at); err != nil || len(r.Findings) != 1 || r.Findings[0].Package != "pkg:cargo/time" {
		t.Errorf("one record: %+v %v", r, err)
	}
}

func TestParseRefuses(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ format, raw string }{
		"format":     {"spdx", `{}`},
		"cdx json":   {external.FormatCycloneDX, `[`},
		"sarif json": {external.FormatSARIF, `{`},
		"not json":   {external.FormatOSV, `nope`},
		"no id":      {external.FormatOSV, `{"affected":[]}`},
		"space id":   {external.FormatOSV, `[{"id":"A B"}]`},
		"too large":  {external.FormatOSV, "[" + strings.Repeat(" ", external.MaxBytes) + "]"},
	} {
		if _, err := external.Parse(c.format, []byte(c.raw), at); !errors.Is(err, external.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCanonical(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]external.Version{
		"pkg:npm/@acme/widget@1.0.0":          {Package: "pkg:npm/%40acme/widget", Version: "1.0.0"},
		"pkg:pypi/Django_Rest@3.0?arch=x":     {Package: "pkg:pypi/django-rest", Version: "3.0"},
		"pkg:golang/golang.org/x/text@v0.3.0": {Package: "pkg:golang/golang.org/x/text", Version: "v0.3.0"},
	} {
		if got, ok := external.Canonical(in); !ok || got != want {
			t.Errorf("Canonical(%s) = %+v %v, want %+v", in, got, ok, want)
		}
	}
	for _, in := range []string{"pkg:npm/lodash", "pkg:maven/a/b@1", "lodash@1"} {
		if _, ok := external.Canonical(in); ok {
			t.Errorf("Canonical(%s) ok", in)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(external.FormatOSV, []byte(scannerOut))
	f.Add(external.FormatOSV, []byte(`[{"id":"X","affected":[{"package":{"purl":"pkg:npm/a"},"versions":["1"]}]}]`))
	f.Add(external.FormatCycloneDX, []byte(vdr))
	f.Add(external.FormatSARIF, []byte(sarifLog))
	f.Fuzz(func(t *testing.T, format string, raw []byte) {
		r, err := external.Parse(format, raw, at)
		if err != nil {
			if !errors.Is(err, external.ErrInvalid) {
				t.Fatalf("error %v is not ErrInvalid", err)
			}
			return
		}
		for _, f := range r.Findings {
			if f.Package == "" || f.Version.Version == "" || f.Advisory.ID == "" || len(f.Advisory.Packages) != 0 {
				t.Fatalf("finding %+v", f)
			}
		}
	})
}
