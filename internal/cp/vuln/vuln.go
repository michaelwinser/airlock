// Package vuln is the control plane's vulnerability module (DESIGN §4.3,
// §6.8): OSV advisories, kept current by a periodic sync, matched against
// the catalog to produce findings. This root package holds the types the
// rest of the control plane sees (ARCH-MOD-1); vuln/osv reads OSV's
// public data, vuln/store keeps advisories in PostgreSQL and vuln/ingest
// runs the sync.
//
// Published views (ARCH-MOD-4; migration 0034), a stable contract for
// the reports module, whose columns are only ever added:
//   - vuln.pv_findings: every finding as stored, any source and state,
//     with its advisory's aliases, severity, cvss_score and summary (id,
//     group_id, advisory_id, aliases, severity, cvss_score, summary,
//     version_id, package_purl, version, source, state, first_seen_at,
//     resolved_at, resolved_reason). VEX statements are not applied.
package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/git-pkgs/purl"
	"github.com/git-pkgs/vulns"
)

// Ecosystem is one of OSV's ecosystems and the package URL type Airlock
// records its packages under.
type Ecosystem struct {
	OSV      string // OSV's name, such as "crates.io"
	PURLType string // such as "cargo"
}

// Ecosystems are the day-one ecosystems (PRD §12).
var Ecosystems = []Ecosystem{
	{OSV: "Go", PURLType: "golang"},
	{OSV: "crates.io", PURLType: "cargo"},
	{OSV: "PyPI", PURLType: "pypi"},
	{OSV: "RubyGems", PURLType: "gem"},
	{OSV: "npm", PURLType: "npm"},
}

// EcosystemByOSV returns the ecosystem OSV calls name.
func EcosystemByOSV(name string) (Ecosystem, bool) {
	i := slices.IndexFunc(Ecosystems, func(e Ecosystem) bool { return e.OSV == name })
	if i < 0 {
		return Ecosystem{}, false
	}
	return Ecosystems[i], true
}

// Severity levels, from CVSS where the advisory has a vector, otherwise
// from the database's own rating.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityUnknown  = "unknown"
)

// Advisory is one OSV advisory, as stored.
type Advisory struct {
	ID        string
	Modified  time.Time
	Published time.Time // zero if not given
	Withdrawn time.Time // zero unless withdrawn
	Summary   string
	Severity  string   // one of the Severity constants
	CVSS      *float64 // highest CVSS base score, if any
	Aliases   []string
	// Packages are the versionless package URLs it names in the day-one
	// ecosystems, sorted, in the catalog's spelling.
	Packages []string
	Doc      json.RawMessage // the OSV record
	OSV      vulns.Vulnerability
}

// ErrInvalid reports an OSV record Airlock cannot use.
var ErrInvalid = errors.New("invalid OSV record")

// maxRecord bounds one OSV record. The largest in OSV are far smaller.
const maxRecord = 4 << 20

// ParseOSV parses one OSV JSON record.
func ParseOSV(raw []byte) (Advisory, error) {
	if len(raw) > maxRecord {
		return Advisory{}, fmt.Errorf("%w: %d bytes", ErrInvalid, len(raw))
	}
	var v vulns.Vulnerability
	if err := json.Unmarshal(raw, &v); err != nil {
		return Advisory{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if v.ID == "" || v.Modified.IsZero() {
		return Advisory{}, fmt.Errorf("%w: no id or modified time", ErrInvalid)
	}
	a := Advisory{
		ID: v.ID, Modified: v.Modified.UTC(), Published: v.Published.UTC(), Summary: v.Summary,
		Severity: severity(&v), Aliases: v.Aliases, Packages: packages(v.Affected), Doc: raw, OSV: v,
	}
	if v.Withdrawn != nil {
		a.Withdrawn = v.Withdrawn.UTC()
	}
	if s := v.CVSSScore(); s >= 0 {
		a.CVSS = &s
	}
	return a, nil
}

func severity(v *vulns.Vulnerability) string {
	switch l := v.SeverityLevel(); l {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return l
	default:
		return SeverityUnknown
	}
}

func packages(affected []vulns.Affected) []string {
	seen := map[string]bool{}
	for _, a := range affected {
		if p, ok := PackageURL(a.Package.Ecosystem, a.Package.Name); ok {
			seen[p] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// PackageURL returns the versionless package URL Airlock records a
// package under, for an OSV ecosystem and package name; ok is false for
// ecosystems outside the day-one set. It must spell names exactly as the
// edge's classifiers do (internal/edge/classify): PyPI names are PEP 503
// normalized, the rest are as the ecosystem writes them.
func PackageURL(osvEcosystem, name string) (string, bool) {
	e, ok := EcosystemByOSV(osvEcosystem)
	if !ok || name == "" {
		return "", false
	}
	p := purl.MakePURL(e.PURLType, name, "")
	if p == nil || p.Name == "" {
		return "", false
	}
	return p.ComparisonForm().String(), true
}

// Feed is how far one ecosystem's OSV export has been read.
type Feed struct {
	Ecosystem      string    // OSV's name
	Watermark      time.Time // newest modified time ingested; zero before bootstrap
	BootstrappedAt time.Time
	SyncedAt       time.Time // last success; zero if never
	AttemptedAt    time.Time
	LastError      string // of the last attempt; empty if it succeeded
}

// SourceOSV marks findings Airlock made by matching OSV advisories, as
// opposed to findings reported by scanners and other tools, which carry
// the name of their source (POST /v1/findings:ingest).
const SourceOSV = "osv"

// Ingested is what storing a report changed.
type Ingested struct {
	Versions int // the versions the report named
	Opened   int // findings opened or reopened
	Resolved int // findings of the source the report no longer lists
}

// Ingester stores reports from other tools (POST /v1/findings:ingest).
type Ingester interface {
	// Ingest reads a report in format and makes the findings of source
	// for the versions it names exactly the report's. Versions not in
	// the catalog are added. A report Airlock cannot read is
	// ErrInvalidReport. actor names who sent it, for the audit log.
	Ingest(ctx context.Context, actor, source, format string, raw []byte) (Ingested, error)
}

// VEX statuses (DESIGN §7.6), as OpenVEX names them.
const (
	VEXNotAffected        = "not_affected"
	VEXAffected           = "affected"
	VEXFixed              = "fixed"
	VEXUnderInvestigation = "under_investigation"
)

// MaxReport bounds one report.
const MaxReport = 16 << 20

// ErrInvalidReport is a report, or a source name, Airlock cannot use.
var ErrInvalidReport = errors.New("invalid report")

var sourceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

// CheckSource reports whether name can name a source of findings: lower
// case letters, digits and hyphens, and not SourceOSV, which is
// Airlock's own.
func CheckSource(name string) error {
	if !sourceName.MatchString(name) || name == SourceOSV {
		return fmt.Errorf("%w: source %q is not 1 to 40 lower-case letters, digits and hyphens starting with a letter, other than %q", ErrInvalidReport, name, SourceOSV)
	}
	return nil
}

// Finding states and reasons for resolving one.
const (
	StateOpen         = "open"
	StateResolved     = "resolved"
	ReasonWithdrawn   = "withdrawn"    // the advisory was withdrawn
	ReasonNotAffected = "not_affected" // the advisory no longer names the version
	ChangeCreated     = "created"
	ChangeReopened    = "reopened"
	ChangeResolved    = "resolved"
)

// Finding is one advisory affecting one catalog version. Reports show
// findings grouped (Group, Merge): there, ID is the group's.
type Finding struct {
	ID         string
	AdvisoryID string
	VersionID  int64
	Package    string // versionless package URL
	Version    string
}

// FindingChange is a finding that matching created, reopened or resolved.
type FindingChange struct {
	Finding
	Change string // ChangeCreated, ChangeReopened or ChangeResolved
	Reason string // for ChangeResolved: ReasonWithdrawn or ReasonNotAffected
}

// SeverityRank orders severities, unknown lowest; 0 for anything else.
func SeverityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Report is a finding as reports show it.
type Report struct {
	Finding
	State      string
	FirstSeen  time.Time
	ResolvedAt time.Time // zero while open
	Reason     string    // why it was resolved
	Advisory   AdvisorySummary
	FixedIn    string // the lowest version that fixes it, if the advisory says
	// Summary says what the vulnerability is: Advisory's own summary or,
	// if it has none, another member's (Merge), else Advisory.Summary.
	Summary string
	// AlsoKnownAs are the other IDs of the vulnerability: the other
	// advisories reporting it for this version, and every alias (Merge).
	AlsoKnownAs []string
	// Sources are who reported it: SourceOSV for Airlock's own matching,
	// and the source of each report that did (Merge), sorted.
	Sources []string
	// VEX is the statement in force for it, if any (EffectiveVEX).
	VEX *VEX
}

// AdvisorySummary is what reports show of an advisory.
type AdvisorySummary struct {
	ID        string
	Summary   string // the advisory's, or made from its details (Untitled)
	Untitled  bool   // Summary was made from the details: the advisory has none
	Severity  string
	CVSS      *float64
	Aliases   []string
	Published time.Time
	Modified  time.Time
	Withdrawn time.Time
}

// Filter selects findings.
type Filter struct {
	// Scoped limits findings to VersionIDs (none, if it is empty).
	Scoped     bool
	VersionIDs []int64
	Package    string   // a versionless package URL, or empty for any
	Severity   string   // the lowest severity to include, or empty for all
	States     []string // StateOpen, StateResolved; empty means open
	Source     string   // only findings this source reported, or empty for any
	// NotAffected keeps findings a VEX statement says are not_affected,
	// which are left out otherwise.
	NotAffected bool
}

// Page asks for one page: Cursor is the previous page's next cursor.
type Page struct {
	Cursor string
	Limit  int
}

// ErrBadCursor is a cursor this module did not return.
var ErrBadCursor = errors.New("cursor is not one this API returned")

// Reports reads findings for people.
type Reports interface {
	// Findings returns findings, grouped, most severe first, then newest.
	Findings(ctx context.Context, f Filter, p Page) (reports []Report, next string, err error)
	// Advisory looks an advisory up by its ID or any alias, such as a
	// CVE, and returns it with every finding of the vulnerability, open
	// first. Where several advisories have the alias, it returns the best
	// (CompareAdvisories). ok is false if none is stored.
	Advisory(ctx context.Context, id string) (a AdvisorySummary, findings []Report, ok bool, err error)
}
