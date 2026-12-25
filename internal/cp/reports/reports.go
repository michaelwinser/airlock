// Package reports is the control plane's reports module (DESIGN §4.3):
// read models across modules (the report catalog) and exports (M9a). It reads other modules
// only through their published views (ARCH-MOD-4). This root package
// holds the Service interface, its types and errors (ARCH-MOD-1);
// reports/store implements it on PostgreSQL and the control plane's
// storage (internal/cp/blobstore, ADR-0019).
//
// An export is a job (KindExport): it writes a dataset to storage as CSV
// or JSON lines, records each file with its row count and SHA-256, and
// the API hands out short-lived download links to them.
package reports

import (
	"context"
	"errors"
	"time"
)

// KindExport is the job that writes an export.
const KindExport = "reports.export"

// Datasets.
const (
	DatasetUsage     = "usage"     // one row per project and version it used
	DatasetEvents    = "events"    // one row per fetch in the hot ledger
	DatasetDecisions = "decisions" // one row per decided version
	DatasetFindings  = "findings"  // one row per finding, any source or state
)

// Formats.
const (
	FormatCSV   = "csv"
	FormatJSONL = "jsonl"
)

// States of an export.
const (
	StateQueued  = "queued"
	StateRunning = "running"
	StateDone    = "done"
	StateFailed  = "failed"
)

// Errors.
var (
	ErrNotFound  = errors.New("not found")
	ErrNoStorage = errors.New("exports need storage: set storage.url (docs/configuration.md)")
)

// InvalidError is a request the module refuses, and why.
type InvalidError struct{ Reason string }

func (e *InvalidError) Error() string { return e.Reason }

// ExportRequest asks for an export.
type ExportRequest struct {
	Dataset, Format string
	// Project limits the export to one project, by path or prj_ ID.
	Project string
	// Since and Until bound events; zero means unbounded.
	Since, Until time.Time
	By           string
}

// File is one file an export wrote.
type File struct {
	Name   string `json:"name"`
	Key    string `json:"key"` // where storage keeps it
	Rows   int64  `json:"rows"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Export is an export and, once done, its files.
type Export struct {
	ID              string // exp_…
	Dataset, Format string
	Project         string // its path, when limited to one
	Since, Until    time.Time
	State, Error    string
	By              string
	CreatedAt       time.Time
	FinishedAt      time.Time
	Files           []File
}

// Link is a download link to a file.
type Link struct {
	File
	URL     string
	Expires time.Time
}

// Column types.
const (
	TypeString  = "string"
	TypeInteger = "integer"
	TypeNumber  = "number"
	TypeTime    = "time" // time.Time, RFC 3339
	TypeDate    = "date" // time.Time, YYYY-MM-DD
	TypeList    = "list" // []string
)

// Report parameters.
const (
	ParamProject = "project"
	ParamSince   = "since"
	ParamUntil   = "until"
)

// Info describes a report in the catalog.
type Info struct {
	Name, Title, Description string
	Params                   []string
}

// Column is one column of a report.
type Column struct{ Name, Type, Description string }

// Params are what a report is run with. Zero values mean the report's
// defaults.
type Params struct {
	Project      string // path or prj_ ID
	Since, Until time.Time
}

// Report is a report's result: a table.
type Report struct {
	Info
	GeneratedAt  time.Time
	Since, Until time.Time // the window, when the report has one
	Project      string    // its path, when limited to one
	Columns      []Column
	Rows         [][]any // values as Column.Type says; nil for none
}

// Service is the reports module.
type Service interface {
	// Catalog lists the reports.
	Catalog() []Info
	// Report runs one.
	Report(ctx context.Context, name string, p Params) (Report, error)
	// CreateExport queues an export.
	CreateExport(ctx context.Context, req ExportRequest) (Export, error)
	// Export returns one export.
	Export(ctx context.Context, id string) (Export, bool, error)
	// Exports returns the newest exports, newest first.
	Exports(ctx context.Context, limit int) ([]Export, error)
	// Links signs download links to a done export's files.
	Links(ctx context.Context, e Export) ([]Link, error)
}
