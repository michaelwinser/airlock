package external

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"github.com/git-pkgs/vulns"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

// osvScanner is osv-scanner's JSON output (--format json).
type osvScanner struct {
	Results []struct {
		Packages []struct {
			Package struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Vulnerabilities []vulns.Vulnerability `json:"vulnerabilities"`
		} `json:"packages"`
	} `json:"results"`
}

// parseOSV reads osv-scanner's output, or OSV records (one, or an array)
// whose affected entries list the exact versions they report: a range
// alone says nothing about a particular version, so it is not read.
func parseOSV(raw []byte, at time.Time) (Report, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '{' && bytes.Contains(raw, []byte(`"results"`)) {
		var s osvScanner
		if err := json.Unmarshal(raw, &s); err == nil && s.Results != nil {
			return fromScanner(s, at)
		}
	}
	records, err := osvRecords(raw)
	if err != nil {
		return Report{}, err
	}
	var r Report
	for _, rec := range records {
		a, err := advisory(rec, "", "", at)
		if err != nil {
			return Report{}, err
		}
		for _, v := range listed(rec.Affected) {
			r.Versions = append(r.Versions, v)
			r.Findings = append(r.Findings, Finding{Version: v, Advisory: a})
		}
	}
	return r, nil
}

// osvRecords reads one OSV record or an array of them.
func osvRecords(raw []byte) ([]vulns.Vulnerability, error) {
	if len(raw) > 0 && raw[0] == '[' {
		var records []vulns.Vulnerability
		if err := json.Unmarshal(raw, &records); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		return records, nil
	}
	var one vulns.Vulnerability
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return []vulns.Vulnerability{one}, nil
}

// listed are the versions affected entries list, of governed packages.
func listed(affected []vulns.Affected) []Version {
	var out []Version
	for _, aff := range affected {
		pkg, ok := affectedPackage(aff.Package)
		if !ok {
			continue
		}
		for _, ver := range aff.Versions {
			if ver != "" {
				out = append(out, Version{Package: pkg, Version: ver})
			}
		}
	}
	return out
}

func fromScanner(s osvScanner, at time.Time) (Report, error) {
	var r Report
	for _, res := range s.Results {
		for _, p := range res.Packages {
			pkg, ok := vuln.PackageURL(p.Package.Ecosystem, p.Package.Name)
			if !ok || p.Package.Version == "" {
				continue
			}
			v := Version{Package: pkg, Version: p.Package.Version}
			r.Versions = append(r.Versions, v)
			for _, rec := range p.Vulnerabilities {
				a, err := advisory(rec, "", "", at)
				if err != nil {
					return Report{}, err
				}
				r.Findings = append(r.Findings, Finding{Version: v, Advisory: a})
			}
		}
	}
	return r, nil
}

// affectedPackage is an OSV affected package in the catalog's spelling,
// by its purl if it has one.
func affectedPackage(p vulns.Package) (string, bool) {
	if p.PURL != "" {
		if pkg, _, ok := canonical(p.PURL); ok {
			return pkg, true
		}
	}
	return vuln.PackageURL(p.Ecosystem, p.Name)
}
