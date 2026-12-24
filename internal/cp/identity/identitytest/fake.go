// Package identitytest is a small in-memory identity.Service for tests of
// its callers (CODE-TEST-1).
package identitytest

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// Fake implements identity.Service in memory. Paths are checked only for
// emptiness and "~"; the store applies the full grammar.
type Fake struct {
	mu       sync.Mutex // guards the maps, n
	projects map[string]identity.Project
	edges    map[string]identity.Edge
	tokens   map[string]string // secret to edge name
	builds   map[shared.Identity]string
	metadata map[string]identity.BuildMetadata // by build ID; last write wins
	n        int
	// Now is every created project's time.
	Now time.Time
	// Actors records the actor of each mutation, in order.
	Actors   []string
	settings identity.Settings
}

var _ identity.Service = (*Fake)(nil)

// CreateProject implements identity.Service. Like the store, it
// registers an observed project in place.
func (f *Fake) CreateProject(_ context.Context, actor, path string) (identity.Project, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if path == "" || strings.Contains(path, "~") {
		return identity.Project{}, fmt.Errorf("%w project path %q", identity.ErrInvalid, path)
	}
	p, ok := f.projects[path]
	if ok && p.RegisteredAt != nil {
		return identity.Project{}, fmt.Errorf("project %q is %w", path, identity.ErrExists)
	}
	if !ok {
		p = f.observeLocked(path)
	}
	now := f.Now
	p.RegisteredAt = &now
	f.projects[path] = p
	f.Actors = append(f.Actors, actor)
	return p, nil
}

// observeLocked returns the project at path, creating it unregistered.
func (f *Fake) observeLocked(path string) identity.Project {
	if f.projects == nil {
		f.projects = map[string]identity.Project{}
	}
	p, ok := f.projects[path]
	if !ok {
		p = identity.Project{ID: f.next(), Path: path, CreatedAt: f.Now}
		f.projects[path] = p
	}
	return p
}

func (f *Fake) next() string {
	f.n++
	return fmt.Sprintf("01J0000000000000000000%04d", f.n)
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
	return identity.Project{}, fmt.Errorf("project %w", identity.ErrNotFound)
}

// ProjectByPath implements identity.Service.
func (f *Fake) ProjectByPath(_ context.Context, path string) (identity.Project, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p, ok := f.projects[path]; ok {
		return p, nil
	}
	return identity.Project{}, fmt.Errorf("project %w", identity.ErrNotFound)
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

// Observe implements identity.Service.
func (f *Fake) Observe(_ context.Context, ids []shared.Identity) (map[shared.Identity]identity.Observed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.builds == nil {
		f.builds = map[shared.Identity]string{}
	}
	out := map[shared.Identity]identity.Observed{}
	for _, i := range ids {
		o := identity.Observed{ProjectID: f.observeLocked(i.Project).ID}
		if i.Build != "" {
			if _, ok := f.builds[i]; !ok {
				f.builds[i] = f.next()
			}
			o.BuildID = f.builds[i]
		}
		out[i] = o
	}
	return out, nil
}

// CreateEdge implements identity.Service.
func (f *Fake) CreateEdge(_ context.Context, actor, name string) (identity.Edge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name == "" || strings.ContainsAny(name, "/ _") {
		return identity.Edge{}, fmt.Errorf("%w edge name %q", identity.ErrInvalid, name)
	}
	if f.edges == nil {
		f.edges = map[string]identity.Edge{}
	}
	if _, ok := f.edges[name]; ok {
		return identity.Edge{}, fmt.Errorf("edge %q is %w", name, identity.ErrExists)
	}
	e := identity.Edge{ID: f.next(), Name: name, CreatedAt: f.Now}
	f.edges[name] = e
	f.Actors = append(f.Actors, actor)
	return e, nil
}

// Edges implements identity.Service.
func (f *Fake) Edges(_ context.Context, after string, limit int) ([]identity.Edge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []identity.Edge
	for _, e := range f.edges {
		if e.Name > after {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// IssueEdgeToken implements identity.Service. Tokens are predictable:
// alk_edge_<edge>_<n>.
func (f *Fake) IssueEdgeToken(_ context.Context, actor, name string) (identity.Token, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.edges[name]; !ok {
		return identity.Token{}, fmt.Errorf("edge %w", identity.ErrNotFound)
	}
	if f.tokens == nil {
		f.tokens = map[string]string{}
	}
	t := identity.Token{ID: f.next(), CreatedAt: f.Now}
	plain := fmt.Sprintf("%s%s_%d", identity.EdgeTokenPrefix, name, f.n)
	t.Secret = secret.New(plain)
	f.tokens[plain] = name
	f.Actors = append(f.Actors, actor)
	return t, nil
}

// AuthenticateEdge implements identity.Service.
func (f *Fake) AuthenticateEdge(_ context.Context, token string) (identity.Edge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name, ok := f.tokens[token]
	if !ok {
		return identity.Edge{}, identity.ErrUnauthenticated
	}
	return f.edges[name], nil
}

// ProjectsByIDs implements identity.Service.
func (f *Fake) ProjectsByIDs(_ context.Context, ids []string) (map[string]identity.Project, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	out := map[string]identity.Project{}
	for _, p := range f.projects {
		if want[p.ID] {
			out[p.ID] = p
		}
	}
	return out, nil
}

// BuildsByIDs implements identity.Service.
func (f *Fake) BuildsByIDs(_ context.Context, ids []string) (map[string]identity.Build, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	out := map[string]identity.Build{}
	for i, id := range f.builds {
		if i.Build != "" && want[id] {
			out[id] = f.build(i, id)
		}
	}
	return out, nil
}

// BuildByName implements identity.Service.
func (f *Fake) BuildByName(_ context.Context, i shared.Identity) (identity.Build, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.builds[i]
	if !ok || i.Build == "" {
		return identity.Build{}, fmt.Errorf("build %w", identity.ErrNotFound)
	}
	return f.build(i, id), nil
}

func (f *Fake) build(i shared.Identity, id string) identity.Build {
	return identity.Build{ID: id, ProjectID: f.projects[i.Project].ID, Project: i.Project, Name: i.Build, CreatedAt: f.Now, Metadata: f.metadata[id]}
}

// LatestBuild implements identity.Service: any build of the project on
// the branch, the one with the greatest ID.
func (f *Fake) LatestBuild(_ context.Context, projectID, branch string) (identity.Build, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var (
		best identity.Build
		ok   bool
	)
	for i, id := range f.builds {
		if f.projects[i.Project].ID == projectID && f.metadata[id].Branch == branch && (!ok || id > best.ID) {
			best, ok = f.build(i, id), true
		}
	}
	if !ok {
		return identity.Build{}, fmt.Errorf("build %w", identity.ErrNotFound)
	}
	return best, nil
}

// SetBuildMetadata implements identity.Service, ignoring at: set fields
// replace stored ones.
func (f *Fake) SetBuildMetadata(ctx context.Context, i shared.Identity, m identity.BuildMetadata, _ time.Time) error {
	obs, err := f.Observe(ctx, []shared.Identity{i})
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.metadata == nil {
		f.metadata = map[string]identity.BuildMetadata{}
	}
	id := obs[i].BuildID
	old := f.metadata[id]
	old.Commit = cmp.Or(m.Commit, old.Commit)
	old.Branch = cmp.Or(m.Branch, old.Branch)
	old.PipelineURL = cmp.Or(m.PipelineURL, old.PipelineURL)
	if m.StartedAt != nil {
		old.StartedAt = m.StartedAt
	}
	if m.FinishedAt != nil {
		old.FinishedAt = m.FinishedAt
	}
	f.metadata[id] = old
	return nil
}

// Settings implements identity.Service.
func (f *Fake) Settings(context.Context) (identity.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settings, nil
}

// UpdateSettings implements identity.Service.
func (f *Fake) UpdateSettings(_ context.Context, actor string, u identity.SettingsUpdate) (identity.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u.RequireRegisteredProject != nil && *u.RequireRegisteredProject != f.settings.RequireRegisteredProject {
		now := f.Now
		f.settings.RequireRegisteredProject, f.settings.UpdatedAt = *u.RequireRegisteredProject, &now
		f.Actors = append(f.Actors, actor)
	}
	return f.settings, nil
}

// RegisteredPaths implements identity.Service.
func (f *Fake) RegisteredPaths(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []string{}
	for path, p := range f.projects {
		if p.RegisteredAt != nil {
			out = append(out, path)
		}
	}
	slices.Sort(out)
	return out, nil
}
