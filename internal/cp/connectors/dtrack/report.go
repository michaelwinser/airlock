package dtrack

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// pulled is what one pull read: each project version's components and
// findings.
type pulled struct {
	Project    project
	Components []component
	Findings   []finding
}

// vdr assembles what a pull read into one CycloneDX VDR, the report
// findings:ingest reads (format cyclonedx): every component with a package
// URL is a version it names, and each finding a vulnerability affecting
// one. Dependency-Track analyzes per project, Airlock's statements are
// org-wide: a finding's analysis becomes the report's only where every
// project version with the finding agrees, or exploitable where any says
// so; otherwise it has none.
func vdr(ps []pulled) ([]byte, error) {
	slices.SortFunc(ps, func(a, b pulled) int {
		return cmp.Or(cmp.Compare(a.Project.Name, b.Project.Name), cmp.Compare(a.Project.Version, b.Project.Version))
	})
	a := assembly{b: cdxBOM{BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1}, seen: map[string]bool{}, vulns: map[vulnKey]*cdxVuln{}}
	for _, p := range ps {
		for _, c := range p.Components {
			a.component(c.PURL)
		}
		for _, f := range p.Findings {
			a.finding(f)
		}
	}
	for _, k := range a.order {
		v := a.vulns[k]
		v.Analysis = agreed(v.analyses)
		a.b.Vulns = append(a.b.Vulns, *v)
	}
	out, err := json.Marshal(a.b)
	if err != nil {
		return nil, fmt.Errorf("encode the Dependency-Track report: %w", err)
	}
	return out, nil
}

type vulnKey struct{ vuln, purl string }

// assembly is a VDR being put together.
type assembly struct {
	b     cdxBOM
	seen  map[string]bool // package URLs among the components
	vulns map[vulnKey]*cdxVuln
	order []vulnKey
}

func (a *assembly) component(purl string) {
	if purl != "" && !a.seen[purl] {
		a.seen[purl] = true
		a.b.Components = append(a.b.Components, cdxComponent{Type: "library", BOMRef: purl, PURL: purl})
	}
}

func (a *assembly) finding(f finding) {
	purl := f.Component.PURL
	if purl == "" || f.Vulnerability.VulnID == "" {
		return
	}
	a.component(purl)
	k := vulnKey{f.Vulnerability.VulnID, purl}
	v, ok := a.vulns[k]
	if !ok {
		v = newVuln(f)
		a.vulns[k] = v
		a.order = append(a.order, k)
	}
	v.analyses = append(v.analyses, analysisOf(f))
}

type cdxBOM struct {
	BOMFormat   string         `json:"bomFormat"`
	SpecVersion string         `json:"specVersion"`
	Version     int            `json:"version"`
	Components  []cdxComponent `json:"components"`
	Vulns       []cdxVuln      `json:"vulnerabilities"`
}

type cdxComponent struct {
	Type   string `json:"type"`
	BOMRef string `json:"bom-ref"`
	PURL   string `json:"purl"`
}

type cdxRef struct {
	ID string `json:"id"`
}

type cdxVuln struct {
	ID          string      `json:"id"`
	Description string      `json:"description,omitempty"`
	Ratings     []cdxRating `json:"ratings,omitempty"`
	References  []cdxRef    `json:"references,omitempty"`
	Affects     []cdxAffect `json:"affects"`
	Analysis    *cdxAnalyze `json:"analysis,omitempty"`
	analyses    []*cdxAnalyze
}

type cdxAffect struct {
	Ref string `json:"ref"`
}

type cdxRating struct {
	Severity string  `json:"severity,omitempty"`
	Score    float64 `json:"score,omitempty"`
}

type cdxAnalyze struct {
	State         string `json:"state"`
	Justification string `json:"justification,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

func newVuln(f finding) *cdxVuln {
	fv := f.Vulnerability
	v := &cdxVuln{ID: fv.VulnID, Description: cmp.Or(fv.Title, fv.Description), Affects: []cdxAffect{{Ref: f.Component.PURL}}}
	if s := strings.ToLower(fv.Severity); s != "" && s != "unassigned" || fv.CVSSv3 > 0 {
		v.Ratings = []cdxRating{{Severity: s, Score: fv.CVSSv3}}
	}
	var refs []string
	for _, a := range fv.Aliases {
		for _, id := range a {
			if id != "" && id != fv.VulnID && !slices.Contains(refs, id) {
				refs = append(refs, id)
			}
		}
	}
	slices.Sort(refs)
	for _, id := range refs {
		v.References = append(v.References, cdxRef{ID: id})
	}
	return v
}

// analysisOf is a finding's analysis in CycloneDX's terms, or nil if it
// has none.
func analysisOf(f finding) *cdxAnalyze {
	state := map[string]string{
		"NOT_AFFECTED": "not_affected", "FALSE_POSITIVE": "false_positive", "RESOLVED": "resolved",
		"EXPLOITABLE": "exploitable", "IN_TRIAGE": "in_triage",
	}[f.Analysis.State]
	if state == "" {
		return nil
	}
	a := &cdxAnalyze{State: state, Detail: f.Analysis.Detail}
	if j := f.Analysis.Justification; j != "" && j != "NOT_SET" {
		a.Justification = strings.ToLower(j)
	}
	return a
}

// agreed is the analysis every project version gives, the first
// exploitable one if any is, or nil.
func agreed(as []*cdxAnalyze) *cdxAnalyze {
	if i := slices.IndexFunc(as, func(a *cdxAnalyze) bool { return a != nil && a.State == "exploitable" }); i >= 0 {
		return as[i]
	}
	if len(as) == 0 || as[0] == nil {
		return nil
	}
	for _, a := range as[1:] {
		if a == nil || a.State != as[0].State {
			return nil
		}
	}
	return as[0]
}
