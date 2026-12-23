// Package id generates identifiers: ULIDs, which sort by creation time and
// let receivers deduplicate (DESIGN §4.2). Code takes a Generator so tests
// get predictable IDs from idtest (CODE-TIME-2).
package id

import (
	"crypto/rand"
	"io"
	"sync"

	"github.com/oklog/ulid/v2"

	"github.com/michaelwinser/airlock/internal/shared/clock"
)

// Generator makes unique IDs.
type Generator interface {
	New() string
}

// ULID generates ULIDs from a clock and crypto/rand. It is safe for
// concurrent use, and IDs from one generator increase strictly.
type ULID struct {
	clk     clock.Clock
	mu      sync.Mutex // guards entropy
	entropy io.Reader
}

// NewULID returns a ULID generator reading time from clk.
func NewULID(clk clock.Clock) *ULID {
	return &ULID{clk: clk, entropy: ulid.Monotonic(rand.Reader, 0)}
}

// New returns a new ULID string.
func (g *ULID) New() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	// MustNew fails only if entropy fails or the monotonic counter overflows
	// within one millisecond (2^80 IDs): neither can be handled usefully.
	return ulid.MustNew(ulid.Timestamp(g.clk.Now()), g.entropy).String()
}
