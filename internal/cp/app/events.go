package app

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/connectors"
	"github.com/michaelwinser/airlock/internal/cp/connectors/dtrack"
	"github.com/michaelwinser/airlock/internal/cp/connectors/webhook"
	"github.com/michaelwinser/airlock/internal/cp/cpconfig"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/sbom"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/match"
	vulnstore "github.com/michaelwinser/airlock/internal/cp/vuln/store"
	"github.com/michaelwinser/airlock/internal/shared/buildinfo"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

// Event types (docs/webhooks.md).
const (
	eventFindingCreated  = "finding.created"
	eventFindingResolved = "finding.resolved"
	eventApprovalAsked   = "approval.requested"
	eventApprovalDecided = "approval.decided"
	eventPrefix          = "evt_"
)

// webhooks returns the webhook sender, or nil when no endpoint is
// configured. The configuration was validated, so the secrets parse.
func webhooks(cfg cpconfig.Webhooks, queue jobs.Enqueuer, clk clock.Clock) *webhook.Sender {
	all := cfg.All()
	if len(all) == 0 {
		return nil
	}
	eps := make([]webhook.Endpoint, len(all))
	for i, e := range all {
		eps[i] = webhook.Endpoint{Name: e.Name, URL: e.URL.Reveal(), Events: e.Events}
		if !e.Secret.Empty() {
			eps[i].Key, _ = connectors.ParseWebhookSecret(e.Secret.Reveal()) // Validated with the configuration.
		}
	}
	// No redirects: a receiver that moved says so with an error, which
	// retries, rather than taking the event somewhere unconfigured.
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return webhook.New(eps, hc, queue, "airlock-cp/"+buildinfo.Get().Version, clk)
}

// findingEvents tells n about the findings matching changed, in the
// matching transaction; nil if there is nothing to tell.
func findingEvents(n connectors.Notifier, clk clock.Clock, ids id.Generator) match.Changed {
	if n == nil {
		return nil
	}
	return func(ctx context.Context, m *vulnstore.Matching, changes []vuln.FindingChange) error {
		fids := make([]string, len(changes))
		for i, c := range changes {
			fids[i] = c.ID
		}
		reports, err := m.Reports(ctx, fids)
		if err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		at := clk.Now()
		events := make([]connectors.Event, 0, len(reports))
		for _, c := range changes {
			for _, r := range reports {
				if r.ID != c.ID {
					continue
				}
				e, err := findingEvent(c, r, ids.New(), at)
				if err != nil {
					return err
				}
				events = append(events, e)
			}
		}
		return n.Notify(ctx, m.Tx(), events)
	}
}

func findingEvent(c vuln.FindingChange, r vuln.Report, ulid string, at time.Time) (connectors.Event, error) {
	typ := eventFindingCreated // Reopened is, to a receiver, new again.
	if c.Change == vuln.ChangeResolved {
		typ = eventFindingResolved
	}
	body, err := api.WebhookEvent(eventPrefix+ulid, typ, at, r)
	return connectors.Event{ID: eventPrefix + ulid, Type: typ, Body: body}, err //nolint:wrapcheck // Says what failed.
}

// approvalEvents tells n about approval requests opened and decided, in
// the transaction that changed them.
func approvalEvents(n connectors.Notifier, clk clock.Clock, ids id.Generator) func(ctx context.Context, tx pgx.Tx, changes []policy.ApprovalChange) error {
	return func(ctx context.Context, tx pgx.Tx, changes []policy.ApprovalChange) error {
		at := clk.Now()
		events := make([]connectors.Event, 0, len(changes))
		for _, c := range changes {
			typ := eventApprovalDecided
			if c.Opened {
				typ = eventApprovalAsked
			}
			evid := eventPrefix + ids.New()
			body, err := api.ApprovalWebhookEvent(evid, typ, at, c.Request)
			if err != nil {
				return err //nolint:wrapcheck // Says what failed.
			}
			events = append(events, connectors.Event{ID: evid, Type: typ, Body: body})
		}
		return n.Notify(ctx, tx, events)
	}
}

// waiverEvents tells n about waivers added, revoked, about to expire and
// expired, in the transaction that recorded it.
func waiverEvents(n connectors.Notifier, clk clock.Clock, ids id.Generator) func(ctx context.Context, tx pgx.Tx, changes []policy.WaiverChange) error {
	return func(ctx context.Context, tx pgx.Tx, changes []policy.WaiverChange) error {
		at := clk.Now()
		events := make([]connectors.Event, 0, len(changes))
		for _, c := range changes {
			evid := eventPrefix + ids.New()
			body, err := api.WaiverWebhookEvent(evid, c.Event, at, c.Waiver)
			if err != nil {
				return err //nolint:wrapcheck // Says what failed.
			}
			events = append(events, connectors.Event{ID: evid, Type: c.Event, Body: body})
		}
		return n.Notify(ctx, tx, events)
	}
}

// decisionEvents tells n about decisions whose state changed, in the
// transaction that recorded them.
func decisionEvents(n connectors.Notifier, ids id.Generator) func(ctx context.Context, tx pgx.Tx, changes []policy.DecisionChange) error {
	return func(ctx context.Context, tx pgx.Tx, changes []policy.DecisionChange) error {
		events := make([]connectors.Event, 0, len(changes))
		for _, c := range changes {
			evid := eventPrefix + ids.New()
			body, err := api.DecisionWebhookEvent(evid, c)
			if err != nil {
				return err //nolint:wrapcheck // Says what failed.
			}
			events = append(events, connectors.Event{ID: evid, Type: policy.EventDecisionChanged, Body: body})
		}
		return n.Notify(ctx, tx, events)
	}
}

// scanEvents are the scan.verdict webhooks of newly recorded verdicts.
func scanEvents(n connectors.Notifier, ids id.Generator) func(ctx context.Context, tx pgx.Tx, vs []policy.ScanVerdict) error {
	return func(ctx context.Context, tx pgx.Tx, vs []policy.ScanVerdict) error {
		events := make([]connectors.Event, 0, len(vs))
		for _, v := range vs {
			evid := eventPrefix + ids.New()
			body, err := api.ScanWebhookEvent(evid, v)
			if err != nil {
				return err //nolint:wrapcheck // Says what failed.
			}
			events = append(events, connectors.Event{ID: evid, Type: policy.EventScanVerdict, Body: body})
		}
		return n.Notify(ctx, tx, events)
	}
}

// dependencyTrack is the Dependency-Track connector, or nil when
// dtrack.url is unset (Validate requires vuln.enabled with it).
func dependencyTrack(cfg cpconfig.DTrack, db jobs.DB, queue *jobs.Queue, idents identity.Service, sboms sbom.Service, ing vuln.Ingester, opts Options) *dtrack.Connector {
	if !cfg.Enabled() || ing == nil {
		return nil
	}
	return dtrack.New(dtrack.Options{
		URL: cfg.URL.Reveal(), APIKey: cfg.APIKey.Reveal(), DB: db, Queue: queue, Identity: idents, SBOM: sboms, Ingest: ing,
		PullEvery: cfg.PullEvery.D(), UploadDelay: cfg.UploadDelay.D(), Clock: opts.Clock, Log: opts.Log,
	})
}

// dtrackOption is the connector as the API sees it: nil when off.
func dtrackOption(c *dtrack.Connector) connectors.DTrack {
	if c == nil {
		return nil
	}
	return c
}
