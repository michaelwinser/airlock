package external

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/git-pkgs/vulns"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

// sarif is the part of a SARIF 2.1.0 log a dependency scanner's results
// use.
type sarif struct {
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Rules []sarifRule `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations  []sarifLocation `json:"locations"`
			Properties map[string]any  `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

type sarifLocation struct {
	LogicalLocations []struct {
		Name               string `json:"name"`
		FullyQualifiedName string `json:"fullyQualifiedName"`
	} `json:"logicalLocations"`
}

type sarifRule struct {
	ID               string `json:"id"`
	ShortDescription struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
	Properties map[string]any `json:"properties"`
}

// parseSARIF reads a SARIF log whose results are vulnerabilities in
// package versions: the rule is the vulnerability, and the result names
// the version by a package URL, in its properties (purl) or as a logical
// location. Results without one are not read. The versions it names are
// those its results name: SARIF cannot say a version is clean.
func parseSARIF(raw []byte, at time.Time) (Report, error) {
	var l sarif
	if err := json.Unmarshal(raw, &l); err != nil {
		return Report{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if l.Version != "2.1.0" {
		return Report{}, fmt.Errorf("%w: SARIF version %q, not 2.1.0", ErrInvalid, l.Version)
	}
	var r Report
	for _, run := range l.Runs {
		rules := map[string]sarifRule{}
		for _, rl := range run.Tool.Driver.Rules {
			rules[rl.ID] = rl
		}
		for _, res := range run.Results {
			ver, ok := sarifVersion(res.Properties, res.Locations)
			if !ok {
				continue
			}
			rl := rules[res.RuleID]
			v := vulns.Vulnerability{ID: res.RuleID, Summary: rl.ShortDescription.Text, Details: res.Message.Text}
			a, err := advisory(v, sarifSeverity(rl.Properties, res.Level), "", at)
			if err != nil {
				return Report{}, err
			}
			r.Versions = append(r.Versions, ver)
			r.Findings = append(r.Findings, Finding{Version: ver, Advisory: a})
		}
	}
	return r, nil
}

func sarifVersion(props map[string]any, locations []sarifLocation) (Version, bool) {
	if p, ok := props["purl"].(string); ok {
		if v, ok := Canonical(p); ok {
			return v, true
		}
	}
	for _, loc := range locations {
		for _, ll := range loc.LogicalLocations {
			for _, s := range []string{ll.FullyQualifiedName, ll.Name} {
				if v, ok := Canonical(s); ok {
					return v, true
				}
			}
		}
	}
	return Version{}, false
}

// sarifSeverity is the rule's security-severity (a CVSS score, as GitHub
// reads it) as a band, or else the result's level.
func sarifSeverity(props map[string]any, level string) string {
	switch s := props["security-severity"].(type) {
	case string:
		if f, err := strconv.ParseFloat(s, 64); err == nil && band(f) != "" {
			return band(f)
		}
	case float64:
		if band(s) != "" {
			return band(s)
		}
	}
	switch level {
	case "error":
		return vuln.SeverityHigh
	case "warning":
		return vuln.SeverityMedium
	case "note":
		return vuln.SeverityLow
	default:
		return ""
	}
}
