// Package connectors is the control-plane module for what Airlock sends to,
// and takes from, other systems (DESIGN §4): outbound webhooks
// (connectors/webhook, M3) and Dependency-Track (connectors/dtrack, M7).
// Forgejo comes later.
//
// As ARCH-MOD-1 requires, other modules see only this package; the
// composition root wires the sub-packages.
package connectors

import (
	"context"
	"encoding/json"

	"github.com/michaelwinser/airlock/internal/cp/jobs"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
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

// DTrack is the Dependency-Track connector, as the API uses it.
type DTrack interface {
	// BuildFinished queues the upload of a build's SBOM: the build said
	// it finished.
	BuildFinished(ctx context.Context, build shared.Identity) error
	// Sync queues a pull of Dependency-Track's findings now.
	Sync(ctx context.Context) error
}
