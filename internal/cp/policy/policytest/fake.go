// Package policytest provides an in-memory policy.Service for tests of
// the modules that use it.
package policytest

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/policy"
)

// Fake is an in-memory policy.Service. Signed is what Snapshot returns;
// Decisions are what Decision and DecisionFor find.
type Fake struct {
	Signed    policy.Signed
	Now       time.Time
	Decisions []FakeDecision
	Parts     map[string][]byte // gzip-compressed, by digest
	Whys      map[string]policy.Why
	Requests  []policy.ApprovalRequest
	Waived    []policy.Waiver

	LastSchema string

	mu       sync.Mutex
	policies map[string]policy.Policy
	revs     map[string]int64
}

var _ policy.Service = (*Fake)(nil)

// Snapshot implements policy.Service: Signed, whatever the schema, and
// LastSchema records what was asked.
func (f *Fake) Snapshot(_ context.Context, schema string) (policy.Signed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.LastSchema = schema
	return f.Signed, nil
}

// Part implements policy.Service, from Parts.
func (f *Fake) Part(_ context.Context, digest string) ([]byte, error) {
	if gz, ok := f.Parts[digest]; ok {
		return gz, nil
	}
	return nil, fmt.Errorf("%w: no part %s", policy.ErrNotFound, digest)
}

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
		return fmt.Errorf("%w: no policy %s is in force", policy.ErrNotFound, name)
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
		return policy.Policy{}, fmt.Errorf("%w: no policy %s is in force", policy.ErrNotFound, name)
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

// FakeDecision is a decision and its history.
type FakeDecision struct {
	policy.Decision
	Events []policy.DecisionEvent
}

// Decision implements policy.Service.
func (f *Fake) Decision(_ context.Context, id string) (policy.Decision, []policy.DecisionEvent, error) {
	for _, d := range f.Decisions {
		if d.ID == id {
			return d.Decision, d.Events, nil
		}
	}
	return policy.Decision{}, nil, fmt.Errorf("%w: no decision %s", policy.ErrNotFound, id)
}

// DecisionFor implements policy.Service.
func (f *Fake) DecisionFor(_ context.Context, purl string) (policy.Decision, []policy.DecisionEvent, error) {
	for _, d := range f.Decisions {
		if d.PURL == purl {
			return d.Decision, d.Events, nil
		}
	}
	return policy.Decision{}, nil, fmt.Errorf("%w: no decision on %s", policy.ErrNotFound, purl)
}

// DecisionsByVersions implements policy.Service from Decisions.
func (f *Fake) DecisionsByVersions(_ context.Context, versionIDs []int64) (map[int64]policy.Decision, error) {
	out := map[int64]policy.Decision{}
	for _, d := range f.Decisions {
		if slices.Contains(versionIDs, d.VersionID) {
			out[d.VersionID] = d.Decision
		}
	}
	return out, nil
}

// Why implements policy.Service: Whys, or one with no decision.
func (f *Fake) Why(_ context.Context, purl string) (policy.Why, error) {
	if w, ok := f.Whys[purl]; ok {
		return w, nil
	}
	return policy.Why{PURL: purl}, nil
}

// Approvals implements policy.Service: the requests in Requests in state.
func (f *Fake) Approvals(_ context.Context, state, _ string, limit int) ([]policy.ApprovalRequest, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []policy.ApprovalRequest
	for _, r := range f.Requests {
		if r.State == state && len(out) < limit {
			out = append(out, r)
		}
	}
	return out, "", nil
}

// Approval implements policy.Service, from Requests.
func (f *Fake) Approval(_ context.Context, purlOrID string) (policy.ApprovalRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.Requests {
		if r.PURL == purlOrID || r.ID == purlOrID {
			return r, nil
		}
	}
	return policy.ApprovalRequest{}, policy.ErrNotFound
}

// RequestApproval implements policy.Service: it adds an open request to
// Requests, unless the version has one.
func (f *Fake) RequestApproval(_ context.Context, _ string, a policy.Ask) (policy.ApprovalRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, r := range f.Requests {
		if r.PURL == a.PURL {
			if r.State == policy.ApprovalOpen {
				f.Requests[i].RequestedBy, f.Requests[i].Reason = a.By, a.Reason
			}
			return f.Requests[i], nil
		}
	}
	r := policy.ApprovalRequest{
		ID: fmt.Sprintf("%s%026d", policy.ApprovalPrefix, len(f.Requests)+1), VersionID: a.VersionID, PURL: a.PURL, State: policy.ApprovalOpen,
		Rules: []string{}, Groups: []string{}, RequestedBy: a.By, Reason: a.Reason, OpenedAt: f.Now,
	}
	f.Requests = append(f.Requests, r)
	return r, nil
}

// DecideApproval implements policy.Service, on Requests.
func (f *Fake) DecideApproval(_ context.Context, _ string, d policy.ApprovalDecision) (policy.ApprovalRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, r := range f.Requests {
		if r.PURL == d.PURL {
			f.Requests[i].State = map[bool]string{true: policy.ApprovalApproved, false: policy.ApprovalDenied}[d.Approve]
			f.Requests[i].DecidedBy, f.Requests[i].DecidedReason, f.Requests[i].DecidedAt = d.By, d.Reason, f.Now
			return f.Requests[i], nil
		}
	}
	return policy.ApprovalRequest{}, policy.ErrNotFound
}

// AddWaiver implements policy.Service: it adds an active waiver to
// Waived.
func (f *Fake) AddWaiver(_ context.Context, _ string, nw policy.NewWaiver) (policy.Waiver, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := policy.Waiver{
		ID: fmt.Sprintf("%s%026d", policy.WaiverPrefix, len(f.Waived)+1), PURL: nw.PURL, Rules: nw.Rules, Reason: nw.Reason,
		CreatedBy: nw.By, CreatedAt: f.Now, ExpiresAt: nw.ExpiresAt, State: policy.WaiverActive,
	}
	f.Waived = append(f.Waived, w)
	return w, nil
}

// Waivers implements policy.Service, from Waived, newest first.
func (f *Fake) Waivers(_ context.Context, all bool) ([]policy.Waiver, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []policy.Waiver
	for i := len(f.Waived) - 1; i >= 0; i-- {
		if all || f.Waived[i].State == policy.WaiverActive {
			out = append(out, f.Waived[i])
		}
	}
	return out, nil
}

// Waiver implements policy.Service, from Waived.
func (f *Fake) Waiver(_ context.Context, id string) (policy.Waiver, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, w := range f.Waived {
		if w.ID == id {
			return w, nil
		}
	}
	return policy.Waiver{}, policy.ErrNotFound
}

// RevokeWaiver implements policy.Service, on Waived.
func (f *Fake) RevokeWaiver(_ context.Context, _, id, by string) (policy.Waiver, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, w := range f.Waived {
		if w.ID == id {
			f.Waived[i].State, f.Waived[i].RevokedBy, f.Waived[i].RevokedAt = policy.WaiverRevoked, by, f.Now
			return f.Waived[i], nil
		}
	}
	return policy.Waiver{}, policy.ErrNotFound
}
