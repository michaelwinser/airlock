// Package identitytest is a small in-memory identity.Service for tests of
// its callers (CODE-TEST-1).
package identitytest

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/identity"
)

// Fake implements identity.Service in memory. Paths are checked only for
// emptiness and "~"; the store applies the full grammar.
type Fake struct {
	mu       sync.Mutex // guards projects, n
	projects map[string]identity.Project
	n        int
	// Now is every created project's time.
	Now time.Time
	// Actors records the actor of each mutation, in order.
	Actors []string
}

var _ identity.Service = (*Fake)(nil)

// CreateProject implements identity.Service.
func (f *Fake) CreateProject(_ context.Context, actor, path string) (identity.Project, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if path == "" || strings.Contains(path, "~") {
		return identity.Project{}, fmt.Errorf("%w: bad path %q", identity.ErrInvalid, path)
	}
	if f.projects == nil {
		f.projects = map[string]identity.Project{}
	}
	if _, ok := f.projects[path]; ok {
		return identity.Project{}, fmt.Errorf("project %q is %w", path, identity.ErrExists)
	}
	f.n++
	p := identity.Project{ID: fmt.Sprintf("01J0000000000000000000%04d", f.n), Path: path, CreatedAt: f.Now}
	f.projects[path] = p
	f.Actors = append(f.Actors, actor)
	return p, nil
}

// ProjectByID implements identity.Service.
func (f *Fake) ProjectByID(_ context.Context, id string) (identity.Project, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.projects {
		if p.ID == id {
			return p, nil
		}
	}
	return identity.Project{}, identity.ErrNotFound
}

// ProjectByPath implements identity.Service.
func (f *Fake) ProjectByPath(_ context.Context, path string) (identity.Project, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p, ok := f.projects[path]; ok {
		return p, nil
	}
	return identity.Project{}, identity.ErrNotFound
}

// Projects implements identity.Service.
func (f *Fake) Projects(_ context.Context, after string, limit int) ([]identity.Project, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []identity.Project
	for _, p := range f.projects {
		if p.Path > after {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
