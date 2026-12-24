// Package sbom is the control plane's SBOM module (DESIGN §4.3, §6.7):
// SBOMs for builds and projects, assembled from what the edges observed
// them fetch, in CycloneDX 1.6 or SPDX 2.3 JSON. The implementation is in
// export.
package sbom

import (
	"context"
	"errors"
	"time"
)

// Formats.
const (
	FormatCycloneDX = "cyclonedx" // CycloneDX 1.6 JSON
	FormatSPDX      = "spdx"      // SPDX 2.3 JSON
)

// Content types of the formats.
const (
	ContentTypeCycloneDX = "application/vnd.cyclonedx+json"
	ContentTypeSPDX      = "application/spdx+json"
)

// Annotations on every component (FR-6.3). CycloneDX carries them as
// component properties, SPDX as package annotations ("name=value").
const (
	PropObserved   = "airlock:observed"    // "true": an edge served it to the subject
	PropDeclared   = "airlock:declared"    // "true" when an uploaded lockfile names it (M5, declared SBOMs)
	PropDecision   = "airlock:decision"    // allowed, denied, or none when undecided
	PropDecisionID = "airlock:decision-id" // when decided
	PropMonitor    = "airlock:monitor"     // the state with monitor rules enforced, when it differs
	PropFirstParty = "airlock:first-party" // "false" until first-party packages (M8)
	PropFetchedAt  = "airlock:fetched-at"  // when the subject first fetched it (RFC 3339)
)

// ErrFormat is an unknown format.
var ErrFormat = errors.New("unknown SBOM format: want cyclonedx or spdx")

// Subject is what an SBOM describes.
type Subject struct {
	ID      string // the build's or project's ID, as the API gives it (bld_…, prj_…)
	Name    string // the project's path
	Version string // the build's name; empty for a project
	// LedgerID is the ID the ledger knows it by.
	LedgerID string
}

// Window is the days (UTC) a project SBOM covers. A zero Until is today;
// a zero Since is DefaultWindow before Until.
type Window struct{ Since, Until time.Time }

// DefaultWindow is how far back a project SBOM goes by default.
const DefaultWindow = 30 * 24 * time.Hour

// ErrWindow is a window that ends before it starts.
var ErrWindow = errors.New("since is after until")

// Document is an encoded SBOM.
type Document struct {
	Format      string
	ContentType string
	Body        []byte
	Components  int
}

// Service assembles SBOMs.
type Service interface {
	// Build is the SBOM of a build: every version it fetched.
	Build(ctx context.Context, build Subject, format string) (Document, error)
	// Project is the SBOM of a project: every version it fetched on the
	// window's days.
	Project(ctx context.Context, project Subject, w Window, format string) (Document, error)
}
