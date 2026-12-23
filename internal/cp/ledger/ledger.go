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
}

// MaxBatch caps the events in one Ingest call.
const MaxBatch = 500

// ErrTooLarge is a batch of more than MaxBatch events.
var ErrTooLarge = errors.New("too many events in one batch")

// Service records usage.
type Service interface {
	// Ingest records a batch of events from the edge with ID edgeID.
	Ingest(ctx context.Context, edgeID string, events []Event) (Result, error)
}
