package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
)

// EventsSchema is the event schema this control plane accepts
// (ARCH-API-4).
const EventsSchema = "airlock.events/v1"

// usageArtifact is the only event type in airlock.events/v1 so far.
const usageArtifact = "usage.artifact"

// IngestEvents implements gen.StrictServerInterface.
func (s *server) IngestEvents(ctx context.Context, req gen.IngestEventsRequestObject) (gen.IngestEventsResponseObject, error) {
	b := req.Body
	if b.Schema != EventsSchema {
		return nil, &badRequest{fmt.Errorf("schema %q is not supported; this control plane takes %s", b.Schema, EventsSchema)}
	}
	if len(b.Events) > ledger.MaxBatch {
		return nil, &badRequest{fmt.Errorf("%d events in one batch, more than %d", len(b.Events), ledger.MaxBatch)}
	}
	events := make([]ledger.Event, 0, len(b.Events))
	var rejected []ledger.Rejection
	for _, e := range b.Events {
		ev, err := event(e)
		if err != nil {
			rejected = append(rejected, ledger.Rejection{ID: e.Id, Reason: err.Error()})
			continue
		}
		events = append(events, ev)
	}
	res, err := s.ledger.Ingest(ctx, principalOf(ctx).id, events)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	s.events.WithLabelValues("accepted").Add(float64(res.Accepted))
	s.events.WithLabelValues("duplicate").Add(float64(res.Duplicates))
	s.events.WithLabelValues("rejected").Add(float64(len(rejected) + len(res.Rejected)))
	s.anomalies.WithLabelValues(ledger.AnomalyNewNetwork).Add(float64(res.Anomalies))
	out := gen.IngestEvents200JSONResponse{Accepted: res.Accepted, Duplicates: res.Duplicates, Rejected: []gen.Rejection{}}
	for _, r := range append(rejected, res.Rejected...) {
		out.Rejected = append(out.Rejected, gen.Rejection{Id: r.ID, Reason: r.Reason})
	}
	if len(out.Rejected) > 0 {
		s.log.WarnContext(ctx, "events rejected", "edge", principalOf(ctx).name, "batch", b.BatchId,
			"rejected", len(out.Rejected), "first_reason", out.Rejected[0].Reason)
	}
	return out, nil
}

func event(e gen.UsageEvent) (ledger.Event, error) {
	if e.Type != usageArtifact {
		return ledger.Event{}, fmt.Errorf("type %q is not supported", e.Type)
	}
	ev := ledger.Event{
		ID: e.Id, At: e.At, Identity: deref(e.Identity), Ecosystem: e.Ecosystem, Kind: e.Kind,
		Package: deref(e.Purl), Version: deref(e.Version), Filename: deref(e.Filename),
		Status: e.Status, Cache: e.Cache, Bytes: e.Bytes, DurationMS: e.DurationMs,
		UserAgent: deref(e.UserAgent), RequestID: deref(e.RequestId),
	}
	if ip := deref(e.SourceIp); ip != "" {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return ledger.Event{}, errors.New("source_ip is not an IP address")
		}
		ev.SourceIP = addr.Unmap()
	}
	return ev, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
