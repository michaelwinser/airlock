// Package connectors is the control-plane module for what Airlock sends to,
// and takes from, other systems (DESIGN §4): in M3, outbound webhooks
// (connectors/webhook). Forgejo and Dependency-Track come later.
//
// As ARCH-MOD-1 requires, other modules see only this package; the
// composition root wires the sub-packages.
package connectors

import (
	"context"
	"encoding/json"

	"github.com/michaelwinser/airlock/internal/cp/jobs"
)

// Event is one outbound event: its type (such as finding.created) and its
// body, already encoded as the API's WebhookEvent.
type Event struct {
	ID   string // evt_…, the same on every delivery attempt
	Type string
	Body json.RawMessage
}

// Notifier sends events. Notify only queues them, in db's transaction, so
// they go out if and only if what they report is committed.
type Notifier interface {
	Notify(ctx context.Context, db jobs.DB, events []Event) error
}
