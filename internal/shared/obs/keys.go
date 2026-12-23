// Package obs holds what observability code shares across binaries: the
// standard log attribute keys (CODE-LOG-3).
package obs

// Standard slog attribute keys. Use these, not synonyms.
const (
	KeyRequestID  = "request_id"
	KeyJobID      = "job_id"
	KeyEdgeID     = "edge_id"
	KeyPrincipal  = "principal"
	KeyProject    = "project"
	KeyBuild      = "build"
	KeyEcosystem  = "ecosystem"
	KeyPURL       = "purl"
	KeyDecisionID = "decision_id"
	KeyRevision   = "revision"
	KeyErr        = "err"
	KeyMigration  = "migration"
	KeyFile       = "file"
	KeyBatch      = "batch"
)
