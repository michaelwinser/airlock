// Package ledger is the control plane's usage ledger (DESIGN §4.3, §9):
// every fetch the edges report, and the compact tiers that answer "who
// used X?" over all history. This root package holds the Service
// interface and its types (ARCH-MOD-1); ledger/store implements it on
// PostgreSQL.
//
// Ingest is idempotent on event ID: edges deliver at least once. Only
// events that are new update the rollups, in the same transaction.
package ledger

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// Event is one request an edge served (schema airlock.events/v1,
// type usage.artifact).
type Event struct {
	ID         string    // ULID chosen by the edge
	At         time.Time // when the edge served it
	Identity   string    // as asserted; "" for anonymous
	Ecosystem  string
	Kind       string // "artifact", "metadata" or "other"
	Package    string // versionless package URL; "" if not classified
	Version    string
	Filename   string
	Status     int
	Cache      string // "hit", "miss" or "unknown"
	Bytes      int64
	DurationMS int64
	SourceIP   netip.Addr // invalid if unknown
	UserAgent  string
	RequestID  string
}

// Cache states.
const (
	CacheHit     = "hit"
	CacheMiss    = "miss"
	CacheUnknown = "unknown"
)

// Rejection is an event the ledger refused, and why. The edge drops it:
// sending it again cannot succeed.
type Rejection struct {
	ID     string
	Reason string
}

// Result says what became of a batch.
type Result struct {
	Accepted   int // new events, now recorded
	Duplicates int // events recorded by an earlier delivery
	Rejected   []Rejection
	Anomalies  int // anomalies the new events raised
}

// MaxBatch caps the events in one Ingest call.
const MaxBatch = 500

// ErrTooLarge is a batch of more than MaxBatch events.
var ErrTooLarge = errors.New("too many events in one batch")

// Use is one project's use of one version: a usage_summary row with its
// names resolved.
type Use struct {
	ProjectID string
	Project   string // path
	VersionID int64  // the catalog's
	Package   string // versionless package URL
	Version   string
	FirstSeen time.Time
	LastSeen  time.Time
	Builds    int64     // builds of the project that fetched it
	LastBuild *BuildRef // the last build that fetched it, if any did
}

// BuildRef names a build.
type BuildRef struct {
	ID   string
	Name string // the build part of the identity
}

// BuildUsage is what one build fetched.
type BuildUsage struct {
	BuildRef
	ProjectID string
	Project   string
	Versions  int64 // distinct versions fetched
	FirstAt   time.Time
	LastAt    time.Time
	// Components are the versions, sorted by package and version; only
	// filled by Build.
	Components []Component
}

// Component is a version a build or project fetched.
type Component struct {
	VersionID int64 // the catalog's
	Package   string
	Version   string
	// FirstAt is when the build (or project) first fetched it. For a
	// build whose events have left the hot tier, the build's first fetch.
	FirstAt time.Time
}

// Page asks for one page of a list: Cursor is the previous page's
// NextCursor ("" for the first).
type Page struct {
	Cursor string
	Limit  int
}

// ErrBadCursor is a cursor this ledger did not return.
var ErrBadCursor = errors.New("cursor is not one this API returned")

// Service records and answers usage.
type Service interface {
	// Ingest records a batch of events from the edge with ID edgeID.
	Ingest(ctx context.Context, edgeID string, events []Event) (Result, error)
	// PackageUsers returns the projects that used a package (all its
	// versions, or one when version is not empty), most recent first.
	PackageUsers(ctx context.Context, pkg, version string, p Page) (uses []Use, next string, err error)
	// ProjectUsage returns the versions a project used, most recent first.
	ProjectUsage(ctx context.Context, projectID string, p Page) (uses []Use, next string, err error)
	// Builds returns a project's builds that fetched packages, most
	// recent first.
	Builds(ctx context.Context, projectID string, p Page) (builds []BuildUsage, next string, err error)
	// Build returns what a build fetched, with its components.
	Build(ctx context.Context, buildID string) (BuildUsage, error)
	// ProjectComponents returns the versions a project fetched on the
	// days (UTC) from since to until, sorted by package and version.
	ProjectComponents(ctx context.Context, projectID string, since, until time.Time) ([]Component, error)
	// Anomalies returns flagged anomalies, newest first: one project's
	// when projectID is not empty, otherwise every project's.
	Anomalies(ctx context.Context, projectID string, p Page) (anomalies []Anomaly, next string, err error)
}

// AnomalyNewNetwork is a project seen from a network it was not seen
// from before. A project's first network is its baseline, not an
// anomaly.
const AnomalyNewNetwork = "new_network"

// Anomaly is something unusual in the usage of a project. It is a flag
// for people to look at; nothing is blocked.
type Anomaly struct {
	ID         string // the ID of the event that raised it
	Kind       string // AnomalyNewNetwork
	ProjectID  string
	Project    string
	Network    netip.Prefix // the source IP's /24 (IPv4) or /64 (IPv6)
	SourceIP   netip.Addr
	Identity   string // as asserted in the event
	At         time.Time
	DetectedAt time.Time
}

// Network is the network an address is counted in: its /24 for IPv4 (and
// IPv4-mapped IPv6), its /64 for IPv6.
func Network(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := 64
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits) // Only fails for an invalid address, whose prefix is the zero value.
	return p
}
