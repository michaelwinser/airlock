// Package external reads vulnerability reports from other tools
// (POST /v1/findings:ingest, DESIGN §7.6): which package versions a
// vulnerability affects, as a scanner or Dependency-Track says. Each
// format's parser turns a report into the same Report, which matching
// stores as findings of the report's source.
package external

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/git-pkgs/purl"
	"github.com/git-pkgs/vulns"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

// Formats.
const (
	FormatOSV       = "osv"
	FormatCycloneDX = "cyclonedx"
	FormatSARIF     = "sarif"
)

// Formats lists the formats Parse reads.
var Formats = []string{FormatOSV, FormatCycloneDX, FormatSARIF}

// Limits on one report.
const (
	MaxBytes    = vuln.MaxReport
	maxFindings = 20000
)

// ErrInvalid is a report Airlock cannot read.
var ErrInvalid = vuln.ErrInvalidReport

// Version is a package version a report names.
type Version struct {
	Package string // versionless package URL, in the catalog's spelling
	Version string
}

// Finding is a vulnerability a report says affects a version.
type Finding struct {
	Version
	// Advisory is the vulnerability as the report describes it. It names
	// no packages, so OSV matching never uses it.
	Advisory vuln.Advisory
}

// Statement is what a report says of one vulnerability and one version
// (VEX): a CycloneDX analysis, say.
type Statement struct {
	Version
	Advisory      string // the vulnerability's ID in the report
	Status        string // a vuln.VEX status
	Justification string
	Detail        string
}

// Report is what one report states: the findings of every version it
// names, and its VEX statements. A version it names without findings has
// none, as far as the report's source knows.
type Report struct {
	Versions   []Version
	Findings   []Finding
	Statements []Statement
}

// Parse reads a report in format; at dates advisories the report gives
// no modification time for.
func Parse(format string, raw []byte, at time.Time) (Report, error) {
	if len(raw) > MaxBytes {
		return Report{}, fmt.Errorf("%w: %d bytes, more than %d", ErrInvalid, len(raw), MaxBytes)
	}
	var r Report
	var err error
	switch format {
	case FormatOSV:
		r, err = parseOSV(raw, at)
	case FormatCycloneDX:
		r, err = parseCycloneDX(raw, at)
	case FormatSARIF:
		r, err = parseSARIF(raw, at)
	default:
		return Report{}, fmt.Errorf("%w: format %q is not one of %s", ErrInvalid, format, strings.Join(Formats, ", "))
	}
	if err != nil {
		return Report{}, err
	}
	if len(r.Findings) > maxFindings {
		return Report{}, fmt.Errorf("%w: %d findings, more than %d", ErrInvalid, len(r.Findings), maxFindings)
	}
	return r.tidy(), nil
}

// tidy sorts the report and drops repeats.
func (r Report) tidy() Report {
	cmpV := func(a, b Version) int { return strings.Compare(a.Package+"@"+a.Version, b.Package+"@"+b.Version) }
	slices.SortFunc(r.Versions, cmpV)
	r.Versions = slices.Compact(r.Versions)
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		if c := cmpV(a.Version, b.Version); c != 0 {
			return c
		}
		return strings.Compare(a.Advisory.ID, b.Advisory.ID)
	})
	r.Findings = slices.CompactFunc(r.Findings, func(a, b Finding) bool { return a.Version == b.Version && a.Advisory.ID == b.Advisory.ID })
	return r
}

// Canonical spells a versioned package URL as the catalog does; ok is
// false if it is not one, or not of an ecosystem Airlock governs.
func Canonical(s string) (Version, bool) {
	pkg, version, ok := canonical(s)
	if !ok || version == "" {
		return Version{}, false
	}
	return Version{Package: pkg, Version: version}, true
}

// canonical spells a package URL, with or without a version, as the
// catalog does, and returns its version apart.
func canonical(s string) (pkg, version string, ok bool) {
	p, err := purl.Parse(s)
	if err != nil || p.Name == "" || !governed(p.Type) {
		return "", "", false
	}
	version = p.Version
	p.Version, p.Qualifiers, p.Subpath = "", nil, ""
	return p.ComparisonForm().String(), version, true
}

func governed(purlType string) bool {
	return slices.ContainsFunc(vuln.Ecosystems, func(e vuln.Ecosystem) bool { return e.PURLType == purlType })
}

// advisory makes the stored form of a vulnerability a report describes:
// an OSV record with no affected packages. severity is a vuln severity
// level, vector a CVSS vector (either may be empty).
func advisory(v vulns.Vulnerability, severity, vector string, at time.Time) (vuln.Advisory, error) {
	if v.ID == "" || len(v.ID) > 200 || strings.ContainsAny(v.ID, " \t\r\n") {
		return vuln.Advisory{}, fmt.Errorf("%w: vulnerability ID %q", ErrInvalid, v.ID)
	}
	v.Affected = nil
	if v.Modified.IsZero() {
		v.Modified = at
	}
	if vector != "" && !slices.ContainsFunc(v.Severity, func(s vulns.Severity) bool { return s.Score == vector }) {
		v.Severity = append(v.Severity, vulns.Severity{Type: cvssType(vector), Score: vector})
	}
	if severity != "" && severity != vuln.SeverityUnknown {
		if v.DatabaseSpecific == nil {
			v.DatabaseSpecific = map[string]any{}
		}
		if _, ok := v.DatabaseSpecific["severity"]; !ok {
			v.DatabaseSpecific["severity"] = strings.ToUpper(severity)
		}
	}
	doc, err := json.Marshal(v)
	if err != nil {
		return vuln.Advisory{}, fmt.Errorf("encode advisory %s: %w", v.ID, err)
	}
	a, err := vuln.ParseOSV(doc)
	if err != nil {
		return vuln.Advisory{}, fmt.Errorf("%w: vulnerability %s: %w", ErrInvalid, v.ID, err)
	}
	return a, nil
}

func cvssType(vector string) string {
	switch {
	case strings.HasPrefix(vector, "CVSS:4"):
		return "CVSS_V4"
	case strings.HasPrefix(vector, "CVSS:3"):
		return "CVSS_V3"
	default:
		return "CVSS_V2"
	}
}
