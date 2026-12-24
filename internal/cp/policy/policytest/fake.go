// Package policytest provides an in-memory policy.Service for tests of
// the modules that use it.
package policytest

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/policy"
)

// Fake is an in-memory policy.Service. Signed is what Snapshot returns.
type Fake struct {
	Signed policy.Signed
	Now    time.Time

	mu       sync.Mutex
	policies map[string]policy.Policy
	revs     map[string]int64
}

var _ policy.Service = (*Fake)(nil)

// Snapshot implements policy.Service.
func (f *Fake) Snapshot(context.Context) (policy.Signed, error) { return f.Signed, nil }

// Apply implements policy.Service.
func (f *Fake) Apply(_ context.Context, actor string, doc policy.Document) (policy.Policy, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.policies == nil {
		f.policies, f.revs = map[string]policy.Policy{}, map[string]int64{}
	}
	if p, ok := f.policies[doc.Name]; ok && p.Source == doc.Source {
		return p, false, nil
	}
	f.revs[doc.Name]++
	p := policy.Policy{
		Name: doc.Name, Revision: f.revs[doc.Name], Source: doc.Source, FailMode: doc.FailMode,
		Rules: doc.Rules, AppliedBy: actor, AppliedAt: f.Now,
	}
	f.policies[doc.Name] = p
	return p, true, nil
}

// Delete implements policy.Service.
func (f *Fake) Delete(_ context.Context, _, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.policies[name]; !ok {
		return fmt.Errorf("%w: %s", policy.ErrNotFound, name)
	}
	delete(f.policies, name)
	f.revs[name]++
	return nil
}

// Policy implements policy.Service.
func (f *Fake) Policy(_ context.Context, name string) (policy.Policy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.policies[name]
	if !ok {
		return policy.Policy{}, fmt.Errorf("%w: %s", policy.ErrNotFound, name)
	}
	return p, nil
}

// Policies implements policy.Service.
func (f *Fake) Policies(context.Context) ([]policy.Policy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]policy.Policy, 0, len(f.policies))
	for _, p := range f.policies {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
