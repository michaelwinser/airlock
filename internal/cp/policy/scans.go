package policy

import (
	"context"
	"time"
)

// EventScanVerdict is the webhook event of a recorded scanner verdict.
const EventScanVerdict = "scan.verdict"

// Scan outcomes, as edges report them.
const (
	ScanPass  = "pass"
	ScanFail  = "fail"
	ScanError = "error"
)

// ScanVerdict is one scanner's verdict on a version's artifact, as an
// edge's admission reported it (DESIGN §7.6).
type ScanVerdict struct {
	ID       string // the scan.verdict event's ULID
	PURL     string // versioned, as decisions spell it
	Scanner  string
	Outcome  string // ScanPass, ScanFail or ScanError
	Reason   string
	Findings []ScanFinding
	Filename string
	EdgeID   string
	At       time.Time
}

// ScanFinding is one thing a scanner found.
type ScanFinding struct {
	Severity    string `json:"severity,omitempty"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
}

// Scans records and reads scanner verdicts.
type Scans interface {
	// RecordScanVerdicts records verdicts an edge shipped; one already
	// recorded (by ID) is a duplicate.
	RecordScanVerdicts(ctx context.Context, vs []ScanVerdict) (recorded, duplicates int, err error)
	// ScanVerdicts are a version's verdicts, newest first (at most 100).
	ScanVerdicts(ctx context.Context, purl string) ([]ScanVerdict, error)
}

// Rescan is a scan a version's scan rule asks edges for: of its artifact
// Filename, served at Path (empty while no edge has served it whole, and
// then no edge is asked).
type Rescan struct {
	Scanner     string
	Rule        string
	Filename    string
	Path        string
	RequestedAt time.Time // when it was first asked for; set when read
}

// MaxRescans is how many rescans one snapshot asks for, oldest first.
const MaxRescans = 1000
