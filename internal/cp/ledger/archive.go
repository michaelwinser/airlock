package ledger

import (
	"context"
	"errors"
	"time"
)

// Rehydration states.
const (
	RehydrateQueued  = "queued"
	RehydrateLoading = "loading"
	RehydrateReady   = "ready"
	RehydrateFailed  = "failed"
)

// MaxRehydrateTTL is the longest a rehydrated month is kept.
const MaxRehydrateTTL = 30 * 24 * time.Hour

// ErrNotArchived is a month the archive does not hold.
var ErrNotArchived = errors.New("that month is not archived: airlockctl ledger archive lists the months that are")

// Segment is a month the archive sweep moved out of PostgreSQL
// (ledger/archive, docs/archive.md).
type Segment struct {
	Period     time.Time // the month's first day, UTC
	Key        string
	Rows       int64
	Bytes      int64
	SHA256     string
	ArchivedAt time.Time
	// Rehydrated is the month's copy in PostgreSQL, if any.
	Rehydrated *Rehydration
}

// Rehydration is an archived month loaded back into its own table.
type Rehydration struct {
	State       string
	Table       string
	Rows        int64
	Error       string
	By          string
	RequestedAt time.Time
	ReadyAt     time.Time
	ExpiresAt   time.Time
}

// Archive is the ledger archive.
type Archive interface {
	// Segments lists the archived months, oldest first.
	Segments(ctx context.Context) ([]Segment, error)
	// Rehydrate loads an archived month into its own table for ttl, or
	// extends a loaded one.
	Rehydrate(ctx context.Context, actor string, month time.Time, ttl time.Duration) (Segment, error)
}
