// Package identity is the control plane's identity module (DESIGN §4.3):
// the organization and its registered projects; builds and edge
// principals as M2 continues. This root package holds the Service
// interface, its types and errors (ARCH-MOD-1); identity/store implements
// it on PostgreSQL.
//
// A project's path is the name package clients assert (DESIGN §5.1), so
// it follows internal/shared/identity's grammar. Registering projects is
// optional until identity.requireRegisteredProject is on.
package identity

import (
	"context"
	"errors"
	"time"
)

// Errors. Callers test them with errors.Is (CODE-ERR-3).
var (
	ErrNotFound = errors.New("no such project")
	ErrExists   = errors.New("already registered")
	// ErrInvalid wraps a description of what is wrong with the input,
	// fit to show the caller.
	ErrInvalid = errors.New("invalid project path")
)

// Project is a registered project.
type Project struct {
	ID        string // ULID
	Path      string // such as "team-a/payments-api"
	CreatedAt time.Time
}

// MaxPage caps the projects one call returns.
const MaxPage = 500

// Service manages the project registry.
type Service interface {
	// CreateProject registers path, auditing the change as actor.
	CreateProject(ctx context.Context, actor, path string) (Project, error)
	// ProjectByID returns the project with ID id.
	ProjectByID(ctx context.Context, id string) (Project, error)
	// ProjectByPath returns the project at path.
	ProjectByPath(ctx context.Context, path string) (Project, error)
	// Projects returns up to limit projects (at most MaxPage) whose paths
	// sort after after, in path order.
	Projects(ctx context.Context, after string, limit int) ([]Project, error)
}
