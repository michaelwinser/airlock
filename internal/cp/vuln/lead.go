package vuln

import (
	"strings"
	"unicode/utf8"
)

// leadMax bounds a summary made from details, in runes.
const leadMax = 160

// Lead makes a one-line summary from an advisory's details, for
// advisories that have none (some PyPI ones): the first sentence of the
// first paragraph, without Markdown heading marks, cut at leadMax runes
// with an ellipsis. It is empty if details is.
func Lead(details string) string {
	para := strings.TrimSpace(details)
	if i := strings.Index(para, "\n\n"); i >= 0 {
		para = para[:i]
	}
	para = strings.TrimLeft(para, "# ")
	s := strings.Join(strings.Fields(strings.ToValidUTF8(para, "")), " ")
	if i := strings.Index(s, ". "); i >= 0 {
		s = s[:i+1]
	}
	if utf8.RuneCountInString(s) <= leadMax {
		return s
	}
	r := []rune(s)[:leadMax-1]
	return strings.TrimRight(string(r), " ") + "…"
}

// Summarize is what reports show of a: its summary or, if it has none,
// Lead of its details (Untitled says so).
func (a Advisory) Summarize() AdvisorySummary {
	s := AdvisorySummary{
		ID: a.ID, Summary: a.Summary, Severity: a.Severity, CVSS: a.CVSS, Aliases: a.Aliases,
		Published: a.Published, Modified: a.Modified, Withdrawn: a.Withdrawn,
	}
	if s.Summary == "" {
		s.Summary = Lead(a.OSV.Details)
		s.Untitled = s.Summary != ""
	}
	return s
}
