package external

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/git-pkgs/vulns"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

// cdx is the part of a CycloneDX BOM (JSON, 1.4 and later) a VDR or VEX
// uses: components, and vulnerabilities naming them in affects.
type cdx struct {
	BOMFormat  string         `json:"bomFormat"`
	Components []cdxComponent `json:"components"`
	Vulns      []cdxVuln      `json:"vulnerabilities"`
}

type cdxVuln struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Detail      string `json:"detail"`
	Ratings     []struct {
		Severity string  `json:"severity"`
		Score    float64 `json:"score"`
		Vector   string  `json:"vector"`
	} `json:"ratings"`
	References []struct {
		ID string `json:"id"`
	} `json:"references"`
	Published time.Time `json:"published,omitzero"`
	Updated   time.Time `json:"updated,omitzero"`
	Affects   []struct {
		Ref string `json:"ref"`
	} `json:"affects"`
	Analysis *struct {
		State         string `json:"state"`
		Justification string `json:"justification"`
		Detail        string `json:"detail"`
	} `json:"analysis"`
}

type cdxComponent struct {
	BOMRef     string         `json:"bom-ref"`
	PURL       string         `json:"purl"`
	Components []cdxComponent `json:"components"`
}

// parseCycloneDX reads a CycloneDX VDR or VEX. The versions it names are
// its components with package URLs of governed ecosystems; a
// vulnerability affects those its affects entries name, by bom-ref or by
// package URL. An analysis becomes a VEX statement, and a vulnerability
// analyzed as not affecting a version is not a finding of it.
func parseCycloneDX(raw []byte, at time.Time) (Report, error) {
	var b cdx
	if err := json.Unmarshal(raw, &b); err != nil {
		return Report{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if b.BOMFormat != "CycloneDX" {
		return Report{}, fmt.Errorf("%w: bomFormat is %q, not CycloneDX", ErrInvalid, b.BOMFormat)
	}
	var r Report
	refs := map[string]Version{}
	r.Versions = componentRefs(b.Components, refs, r.Versions)
	for _, cv := range b.Vulns {
		a, err := cv.advisory(at)
		if err != nil {
			return Report{}, err
		}
		for _, aff := range cv.Affects {
			ver, ok := affected(aff.Ref, refs, &r)
			if !ok {
				continue
			}
			if st, ok := cv.statement(ver); ok {
				r.Statements = append(r.Statements, st)
				if st.Status == vuln.VEXNotAffected || st.Status == vuln.VEXFixed {
					continue
				}
			}
			r.Findings = append(r.Findings, Finding{Version: ver, Advisory: a})
		}
	}
	return r, nil
}

// affected is the version an affects entry names, by bom-ref or package
// URL; one only the entry names is added to r's versions.
func affected(ref string, refs map[string]Version, r *Report) (Version, bool) {
	if ver, ok := refs[ref]; ok {
		return ver, true
	}
	ver, ok := Canonical(ref)
	if ok {
		r.Versions = append(r.Versions, ver)
	}
	return ver, ok
}

// componentRefs adds the governed versions among cs and their nested
// components to versions, and records each by bom-ref and package URL.
func componentRefs(cs []cdxComponent, refs map[string]Version, versions []Version) []Version {
	for _, c := range cs {
		if v, ok := Canonical(c.PURL); ok {
			versions = append(versions, v)
			refs[c.PURL] = v
			if c.BOMRef != "" {
				refs[c.BOMRef] = v
			}
		}
		versions = componentRefs(c.Components, refs, versions)
	}
	return versions
}

// advisory is the vulnerability as Airlock stores it: its references
// are aliases, and its most severe rating its severity.
func (cv cdxVuln) advisory(at time.Time) (vuln.Advisory, error) {
	v := vulns.Vulnerability{ID: cv.ID, Details: strings.TrimSpace(cv.Description + "\n\n" + cv.Detail), Published: cv.Published, Modified: cv.Updated}
	for _, ref := range cv.References {
		if ref.ID != "" && ref.ID != cv.ID {
			v.Aliases = append(v.Aliases, ref.ID)
		}
	}
	severity, vector := "", ""
	for _, rt := range cv.Ratings {
		if s := cdxSeverity(rt.Severity, rt.Score); vuln.SeverityRank(s) > vuln.SeverityRank(severity) {
			severity = s
		}
		if vector == "" && strings.HasPrefix(rt.Vector, "CVSS:") {
			vector = rt.Vector
		}
	}
	return advisory(v, severity, vector, at)
}

// statement is the vulnerability's analysis of ver, if it has one.
func (cv cdxVuln) statement(ver Version) (Statement, bool) {
	if cv.Analysis == nil || cv.Analysis.State == "" {
		return Statement{}, false
	}
	return Statement{Version: ver, Advisory: cv.ID, Status: vexStatus(cv.Analysis.State), Justification: cv.Analysis.Justification, Detail: cv.Analysis.Detail}, true
}

// cdxSeverity is a rating's severity, or its score's band.
func cdxSeverity(s string, score float64) string {
	switch strings.ToLower(s) {
	case vuln.SeverityCritical, vuln.SeverityHigh, vuln.SeverityMedium, vuln.SeverityLow:
		return strings.ToLower(s)
	}
	return band(score)
}

// band is the CVSS qualitative rating of a score.
func band(score float64) string {
	switch {
	case score >= 9:
		return vuln.SeverityCritical
	case score >= 7:
		return vuln.SeverityHigh
	case score >= 4:
		return vuln.SeverityMedium
	case score > 0:
		return vuln.SeverityLow
	default:
		return ""
	}
}

// vexStatus maps a CycloneDX analysis state to a VEX status.
func vexStatus(state string) string {
	switch state {
	case "not_affected", "false_positive":
		return vuln.VEXNotAffected
	case "resolved", "resolved_with_pedigree":
		return vuln.VEXFixed
	case "exploitable":
		return vuln.VEXAffected
	default: // in_triage
		return vuln.VEXUnderInvestigation
	}
}
