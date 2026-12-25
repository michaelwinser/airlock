// Package identity is the control plane's identity module (DESIGN §4.3):
// the organization, its projects and their builds, and the principals that
// authenticate to the control plane (edges, in M2). This root package
// holds the Service interface, its types and errors (ARCH-MOD-1);
// identity/store implements it on PostgreSQL.
//
// A project's path is the name package clients assert (DESIGN §5.1), so
// it follows internal/shared/identity's grammar. A project exists once it
// is registered or once a build names it (observed); registering is
// optional until identity.requireRegisteredProject is on. Builds are
// created on first sight of <project>~<build>.
//
// Edge tokens are random, shown once when issued, and stored only as
// SHA-256 hashes (DESIGN §5.3).
//
// Published views (ARCH-MOD-4; migration 0027), a stable contract for
// the reports module, whose columns are only ever added:
//   - identity.pv_projects: id, path, created_at.
//   - identity.pv_builds: id, project_id, name, created_at.
package identity

import (
	"context"
	"errors"
	"time"

	shared "github.com/michaelwinser/airlock/internal/shared/identity"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// Errors. Callers test them with errors.Is (CODE-ERR-3); each is wrapped
// with what was not found or not valid, in words fit to show the caller.
var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already registered")
	ErrInvalid  = errors.New("invalid")
	// ErrUnauthenticated is a token that is unknown, revoked, or whose
	// principal is disabled.
	ErrUnauthenticated = errors.New("unknown or revoked token")
)

// Project is a registered or observed project.
type Project struct {
	ID        string // ULID
	Path      string // such as "team-a/payments-api"
	CreatedAt time.Time
	// RegisteredAt is when the project was registered; nil for a project
	// only observed in builds.
	RegisteredAt *time.Time
}

// Build is a CI run of a project, created on first sight of
// <project>~<build>.
type Build struct {
	ID        string // ULID
	ProjectID string
	Project   string // the project's path
	Name      string // the build part of the identity, such as "build-0123"
	CreatedAt time.Time
	// Metadata is what the CI job said about the build (M5, ADR-0016);
	// filled by BuildsByIDs and BuildByName.
	Metadata BuildMetadata
}

// BuildMetadata is what a CI job said about its build. Empty fields were
// never set.
type BuildMetadata struct {
	Commit      string
	Branch      string
	PipelineURL string
	StartedAt   *time.Time
	FinishedAt  *time.Time
}

// Metadata fields, as stored.
const (
	FieldCommit      = "commit"
	FieldBranch      = "branch"
	FieldPipelineURL = "pipeline_url"
	FieldStartedAt   = "started_at"
	FieldFinishedAt  = "finished_at"
)

// String is the build's identity, project~build.
func (b Build) String() string { return shared.Identity{Project: b.Project, Build: b.Name}.String() }

// Observed is the stored form of an identity a package client asserted.
type Observed struct {
	ProjectID string
	BuildID   string // empty when the identity names no build
}

// Edge is an edge principal: a data-plane node (DESIGN §5.4).
type Edge struct {
	ID         string // ULID
	Name       string // such as "edge-us-1"
	CreatedAt  time.Time
	LastUsedAt *time.Time // the last time any of its tokens authenticated
}

// Token is a newly issued token. Secret is shown once and never stored.
type Token struct {
	ID        string // ULID
	Secret    secret.String
	CreatedAt time.Time
}

// EdgeTokenPrefix starts every edge token, so a leaked one is
// recognizable (DESIGN §5.3: alk_<kind>_<random>).
const EdgeTokenPrefix = "alk_edge_"

// MaxPage caps the items one list call returns.
const MaxPage = 500

// Service manages projects, builds and principals.
type Service interface {
	// CreateProject registers path (also when it was observed already),
	// auditing the change as actor.
	CreateProject(ctx context.Context, actor, path string) (Project, error)
	// ProjectByID returns the project with ID id.
	ProjectByID(ctx context.Context, id string) (Project, error)
	// ProjectByPath returns the project at path.
	ProjectByPath(ctx context.Context, path string) (Project, error)
	// RegisteredPaths returns the paths of every registered project, in
	// byte order, for the snapshot.
	RegisteredPaths(ctx context.Context) ([]string, error)
	// Projects returns up to limit projects (at most MaxPage) whose paths
	// sort after after, in path order.
	Projects(ctx context.Context, after string, limit int) ([]Project, error)

	// ProjectsByIDs returns the projects with the given IDs; unknown IDs
	// are left out.
	ProjectsByIDs(ctx context.Context, ids []string) (map[string]Project, error)
	// BuildsByIDs returns the builds with the given IDs; unknown IDs are
	// left out.
	BuildsByIDs(ctx context.Context, ids []string) (map[string]Build, error)
	// BuildByName returns the build an identity names.
	BuildByName(ctx context.Context, id shared.Identity) (Build, error)
	// LatestBuild returns the newest build of a project on a branch, by
	// the time the build was first seen.
	LatestBuild(ctx context.Context, projectID, branch string) (Build, error)
	// SetBuildMetadata records what a CI job said about the build id
	// names, creating the build if it is new. A field m sets replaces the
	// stored one only if at is not older than when that was set, so
	// events can arrive in any order.
	SetBuildMetadata(ctx context.Context, id shared.Identity, m BuildMetadata, at time.Time) error

	// Observe returns the stored project and build of each identity,
	// creating those not yet seen. Identities must be valid.
	Observe(ctx context.Context, ids []shared.Identity) (map[shared.Identity]Observed, error)

	// CreateEdge adds an edge principal, auditing the change as actor.
	CreateEdge(ctx context.Context, actor, name string) (Edge, error)
	// Edges returns up to limit edges whose names sort after after.
	Edges(ctx context.Context, after string, limit int) ([]Edge, error)
	// IssueEdgeToken issues a new token for the named edge. Earlier
	// tokens stay valid, so an edge can be rotated without downtime.
	IssueEdgeToken(ctx context.Context, actor, edge string) (Token, error)
	// AuthenticateEdge returns the edge a token belongs to.
	AuthenticateEdge(ctx context.Context, token string) (Edge, error)

	// Settings returns the org-wide identity settings.
	Settings(ctx context.Context) (Settings, error)
	// UpdateSettings applies the fields of u that are set, auditing the
	// change as actor, and returns the result.
	UpdateSettings(ctx context.Context, actor string, u SettingsUpdate) (Settings, error)
}

// Settings are the org-wide identity settings, which edges receive in the
// snapshot (DESIGN §5).
type Settings struct {
	// RequireRegisteredProject has edges refuse identities whose project
	// is not registered, which catches typos.
	RequireRegisteredProject bool       `json:"require_registered_project"`
	UpdatedAt                *time.Time `json:"updated_at,omitempty"` // nil if never changed
}

// SettingsUpdate names the settings to change; nil fields are kept.
type SettingsUpdate struct {
	RequireRegisteredProject *bool
}
