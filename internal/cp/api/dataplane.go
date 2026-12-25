package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

// EventsSchema is the event schema this control plane accepts
// (ARCH-API-4).
const EventsSchema = "airlock.events/v1"

// Event types in airlock.events/v1.
const (
	usageArtifact   = "usage.artifact"
	admissionNotice = "admission.notice"
	buildMetadata   = "build.metadata" // M5, ADR-0016
	buildDeclared   = "build.declared"
	scanVerdict     = "scan.verdict" // M7, DESIGN §7.6
)

// IngestEvents implements gen.StrictServerInterface.
func (s *server) IngestEvents(ctx context.Context, req gen.IngestEventsRequestObject) (gen.IngestEventsResponseObject, error) {
	b := req.Body
	if b.Schema != EventsSchema {
		return nil, &badRequest{fmt.Errorf("schema %q is not supported; this control plane takes %s", b.Schema, EventsSchema)}
	}
	if len(b.Events) > ledger.MaxBatch {
		return nil, &badRequest{fmt.Errorf("%d events in one batch, more than %d", len(b.Events), ledger.MaxBatch)}
	}
	sorted := sortEvents(b.Events, s.catalog != nil)
	res, err := s.ledger.Ingest(ctx, principalOf(ctx).id, sorted.events)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	if err := s.ingestOthers(ctx, sorted, &res); err != nil {
		return nil, err
	}
	rejected := sorted.rejected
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

// sortedEvents are a batch's events by where they go.
type sortedEvents struct {
	events   []ledger.Event
	notices  []catalog.Seen
	metadata []metadataEvent
	declared []ledger.DeclaredPart
	verdicts []policy.ScanVerdict
	rejected []ledger.Rejection
}

func sortEvents(in []gen.UsageEvent, notices bool) sortedEvents {
	var out sortedEvents
	for _, e := range in {
		var err error
		switch {
		case e.Type == admissionNotice && notices:
			var n catalog.Seen
			if n, err = notice(e); err == nil {
				out.notices = append(out.notices, n)
			}
		case e.Type == buildMetadata:
			var m metadataEvent
			if m, err = metadata(e); err == nil {
				out.metadata = append(out.metadata, m)
			}
		case e.Type == buildDeclared:
			out.declared = append(out.declared, declared(e))
		case e.Type == scanVerdict:
			var v policy.ScanVerdict
			if v, err = verdict(e); err == nil {
				out.verdicts = append(out.verdicts, v)
			}
		default:
			var ev ledger.Event
			if ev, err = event(e); err == nil {
				out.events = append(out.events, ev)
			}
		}
		if err != nil {
			out.rejected = append(out.rejected, ledger.Rejection{ID: e.Id, Reason: err.Error()})
		}
	}
	return out
}

// ingestOthers records what is not usage. Each is idempotent, so a
// redelivered event changes nothing; notices and metadata are counted
// as accepted every time.
func (s *server) ingestOthers(ctx context.Context, sorted sortedEvents, res *ledger.Result) error {
	if len(sorted.notices) > 0 {
		if _, err := s.catalog.Record(ctx, sorted.notices); err != nil {
			return err //nolint:wrapcheck // Mapped to a problem by classify.
		}
		res.Accepted += len(sorted.notices)
	}
	for _, m := range sorted.metadata {
		if err := s.identity.SetBuildMetadata(ctx, m.who, m.m, m.at); err != nil {
			return err //nolint:wrapcheck // Mapped to a problem by classify.
		}
		if m.m.FinishedAt != nil && s.dtrack != nil {
			if err := s.dtrack.BuildFinished(ctx, m.who); err != nil {
				return err //nolint:wrapcheck // Mapped to a problem by classify.
			}
		}
		res.Accepted++
	}
	if err := s.recordVerdicts(ctx, sorted.verdicts, res); err != nil {
		return err
	}
	if len(sorted.declared) > 0 {
		d, err := s.ledger.Declare(ctx, sorted.declared)
		if err != nil {
			return err //nolint:wrapcheck // Mapped to a problem by classify.
		}
		res.Accepted += d.Accepted
		res.Duplicates += d.Duplicates
		res.Rejected = append(res.Rejected, d.Rejected...)
	}
	return nil
}

// recordVerdicts records scan verdicts as the sending edge's evidence.
func (s *server) recordVerdicts(ctx context.Context, vs []policy.ScanVerdict, res *ledger.Result) error {
	if len(vs) == 0 || s.scans == nil {
		return nil
	}
	for i := range vs {
		vs[i].EdgeID = principalOf(ctx).id
	}
	n, dup, err := s.scans.RecordScanVerdicts(ctx, vs)
	if err != nil {
		return err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	res.Accepted += n
	res.Duplicates += dup
	return nil
}

type metadataEvent struct {
	who shared.Identity
	m   identity.BuildMetadata
	at  time.Time
}

// metadata is a build.metadata event: what a CI job said about its build.
func metadata(e gen.UsageEvent) (metadataEvent, error) {
	who, err := shared.Parse(deref(e.Identity))
	if err != nil || who.Build == "" {
		return metadataEvent{}, errors.New("build metadata needs an identity that names a build")
	}
	if e.At.IsZero() {
		return metadataEvent{}, errors.New("at is missing")
	}
	m := identity.BuildMetadata{
		Commit: deref(e.Commit), Branch: deref(e.Branch), PipelineURL: deref(e.PipelineUrl),
		StartedAt: e.StartedAt, FinishedAt: e.FinishedAt,
	}
	for _, v := range []string{m.Commit, m.Branch, m.PipelineURL} {
		if len(v) > maxNoticeField {
			return metadataEvent{}, fmt.Errorf("a field is longer than %d bytes", maxNoticeField)
		}
	}
	return metadataEvent{who: who, m: m, at: e.At.UTC()}, nil
}

// declared is a build.declared event; the ledger checks it.
func declared(e gen.UsageEvent) ledger.DeclaredPart {
	p := ledger.DeclaredPart{
		ID: e.Id, At: e.At, Identity: deref(e.Identity), File: deref(e.File), SHA256: deref(e.FileSha256),
		Ecosystem: e.Ecosystem, Bytes: e.Bytes,
	}
	if e.Part != nil {
		p.Part = *e.Part
	}
	if e.Parts != nil {
		p.Parts = *e.Parts
	}
	if e.Components != nil {
		p.Components = make([]ledger.DeclaredComponent, len(*e.Components))
		for i, c := range *e.Components {
			p.Components[i] = ledger.DeclaredComponent{Package: c.Purl, Version: c.Version, Scope: deref(c.Scope)}
		}
	}
	return p
}

func event(e gen.UsageEvent) (ledger.Event, error) {
	if e.Type != usageArtifact {
		return ledger.Event{}, fmt.Errorf("type %q is not supported", e.Type)
	}
	if len(deref(e.Path)) > maxPath {
		return ledger.Event{}, fmt.Errorf("path is longer than %d bytes", maxPath)
	}
	ev := ledger.Event{
		ID: e.Id, At: e.At, Identity: deref(e.Identity), Ecosystem: e.Ecosystem, Kind: e.Kind,
		Package: deref(e.Purl), Version: deref(e.Version), Filename: deref(e.Filename), Path: deref(e.Path),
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

// maxPath bounds an event's path.
const maxPath = 2048

// notice is an admission.notice: a version the engine fetched for the
// first time, for the catalog, which decides it (DESIGN §7.4). It is not
// usage, so it is not in the ledger.
func notice(e gen.UsageEvent) (catalog.Seen, error) {
	pkg, version := deref(e.Purl), deref(e.Version)
	switch {
	case e.At.IsZero():
		return catalog.Seen{}, errors.New("at is missing")
	case e.Ecosystem == "" || len(e.Ecosystem) > 32:
		return catalog.Seen{}, errors.New("ecosystem is missing")
	case !strings.HasPrefix(pkg, "pkg:"+e.Ecosystem+"/") || version == "":
		return catalog.Seen{}, errors.New("an admission notice needs the package URL and version of its ecosystem")
	case len(pkg) > maxNoticeField || len(version) > maxNoticeField || len(deref(e.Filename)) > maxNoticeField:
		return catalog.Seen{}, fmt.Errorf("a field is longer than %d bytes", maxNoticeField)
	}
	return catalog.Seen{Ecosystem: e.Ecosystem, Package: pkg, Version: version, Filename: deref(e.Filename), At: e.At.UTC()}, nil
}

// verdict is a scan.verdict event: a scanner's verdict on an artifact
// (DESIGN §7.6).
func verdict(e gen.UsageEvent) (policy.ScanVerdict, error) {
	n, err := notice(e)
	if err != nil {
		return policy.ScanVerdict{}, errors.New("a scan verdict needs at, the ecosystem, and the package URL and version of its ecosystem")
	}
	v := policy.ScanVerdict{ID: e.Id, PURL: n.Package + "@" + n.Version, Scanner: deref(e.Scanner), Outcome: deref(e.Outcome), Reason: deref(e.Reason), Filename: n.Filename, At: n.At}
	switch {
	case v.Scanner == "" || len(v.Scanner) > 40:
		return policy.ScanVerdict{}, errors.New("a scan verdict needs the scanner's name (at most 40 bytes)")
	case v.Outcome != policy.ScanPass && v.Outcome != policy.ScanFail && v.Outcome != policy.ScanError:
		return policy.ScanVerdict{}, fmt.Errorf("outcome %q is not pass, fail or error", v.Outcome)
	case len(v.Reason) > maxScanText || e.Findings != nil && len(*e.Findings) > maxScanFindings:
		return policy.ScanVerdict{}, fmt.Errorf("a scan verdict's reason is at most %d bytes and its findings at most %d", maxScanText, maxScanFindings)
	}
	for _, f := range deref2(e.Findings) {
		sf := policy.ScanFinding{Severity: deref(f.Severity), Title: deref(f.Title), Description: deref(f.Description)}
		if len(sf.Severity) > maxScanText || len(sf.Title) > maxScanText || len(sf.Description) > maxScanText {
			return policy.ScanVerdict{}, fmt.Errorf("a scan finding's fields are at most %d bytes", maxScanText)
		}
		v.Findings = append(v.Findings, sf)
	}
	return v, nil
}

// Bounds on a scan verdict's text, as edges keep them.
const (
	maxScanText     = 1000
	maxScanFindings = 50
)

func deref2[T any](s *[]T) []T {
	if s == nil {
		return nil
	}
	return *s
}

// maxNoticeField is the ledger's limit on package URLs, versions and file
// names.
const maxNoticeField = 2048

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
