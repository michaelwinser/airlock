// Package policy is the control plane's policy module (DESIGN §4.3, §7):
// policy documents, the decisions they produce, and the snapshot edges
// enforce them by, which it compiles and signs. Approvals, waivers and
// asynchronous requirements arrive in M6.
package policy

import (
	"context"
	"errors"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// Signed is a snapshot as served: its revision and its signed envelope.
type Signed struct {
	Revision int64
	Envelope []byte // snapshot.Envelope JSON, as signed
}

// Policy is one revision of a policy document.
type Policy struct {
	Name      string
	Revision  int64
	Source    string
	FailMode  string
	Rules     []rules.Rule
	AppliedBy string
	AppliedAt time.Time
}

// ErrNotFound means no policy of that name is in force.
var ErrNotFound = errors.New("policy not found")

// Service is the policy module's interface to the rest of the control
// plane.
type Service interface {
	// Snapshot returns the current snapshot, issuing a new revision first
	// if what it carries has changed since the last one.
	Snapshot(ctx context.Context) (Signed, error)

	// Apply puts doc in force as its policy's next revision, audited as
	// actor. Applying the source already in force changes nothing and
	// reports changed false.
	Apply(ctx context.Context, actor string, doc Document) (p Policy, changed bool, err error)
	// Delete takes a policy out of force, audited as actor.
	Delete(ctx context.Context, actor, name string) error
	// Policy returns the revision of a policy in force.
	Policy(ctx context.Context, name string) (Policy, error)
	// Policies returns every policy in force, by name.
	Policies(ctx context.Context) ([]Policy, error)
}
