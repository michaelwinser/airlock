// Package policy is the control plane's policy module (DESIGN §4.3). In
// M2 it compiles and signs the snapshot edges decide by; rules,
// decisions and approvals arrive in M4.
package policy

import "context"

// Signed is a snapshot as served: its revision and its signed envelope.
type Signed struct {
	Revision int64
	Envelope []byte // snapshot.Envelope JSON, as signed
}

// Service is the policy module's interface to the rest of the control
// plane.
type Service interface {
	// Snapshot returns the current snapshot, issuing a new revision first
	// if what it carries has changed since the last one.
	Snapshot(ctx context.Context) (Signed, error)
}
