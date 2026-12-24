package shipper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/edge/spool"
	"github.com/michaelwinser/airlock/internal/shared/obs"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// Sender delivers one batch to the control plane.
type Sender interface {
	Send(ctx context.Context, batch gen.EventBatch) (gen.IngestResult, error)
}

// send ships sealed segments, oldest first, until ctx is done. A segment
// is removed only once the control plane has answered 200 for it; until
// then it is retried with backoff, so nothing is lost while the control
// plane is down or refusing.
func (s *Shipper) send(ctx context.Context) {
	backoff := s.opts.MinBackoff
	for ctx.Err() == nil {
		s.updateDepth()
		seg, ok, err := s.opts.Spool.Oldest()
		if err != nil {
			s.opts.Log.ErrorContext(ctx, "spool read failed", obs.KeyErr, err)
			sleep(ctx, backoff)
			continue
		}
		if !ok {
			sleep(ctx, s.opts.Poll)
			continue
		}
		if err := s.ship(ctx, seg); err != nil {
			if ctx.Err() != nil {
				return
			}
			s.m.failures.Inc()
			s.opts.Log.WarnContext(ctx, "shipping events failed; retrying", obs.KeyBatch, seg.Name,
				"retry_in", backoff.String(), obs.KeyErr, err)
			sleep(ctx, backoff)
			backoff = min(2*backoff, s.opts.MaxBackoff)
			continue
		}
		backoff = s.opts.MinBackoff
		if err := s.opts.Spool.Remove(seg.Name); err != nil {
			s.opts.Log.ErrorContext(ctx, "spool remove failed", obs.KeyBatch, seg.Name, obs.KeyErr, err)
			sleep(ctx, backoff) // Removing again is harmless; resending would be too.
		}
	}
}

// maxBatchBytes keeps a batch below the control plane's 1 MiB body
// limit, with room for the envelope (ADR-0016).
const maxBatchBytes = 768 << 10

func (s *Shipper) ship(ctx context.Context, seg spool.Segment) error {
	var (
		events []gen.UsageEvent
		size   int
		part   int
	)
	flush := func() error {
		if len(events) == 0 {
			return nil
		}
		id := seg.Name
		if part > 0 {
			id = fmt.Sprintf("%s.%d", seg.Name, part)
		}
		part++
		err := s.sendBatch(ctx, gen.EventBatch{Schema: EventsSchema, BatchId: id, Events: events})
		events, size = nil, 0
		return err
	}
	for _, r := range seg.Records {
		var e gen.UsageEvent
		if err := json.Unmarshal(r, &e); err != nil {
			s.m.events.WithLabelValues("dropped").Inc() // Not written by this shipper.
			continue
		}
		if len(events) > 0 && (size+len(r) > maxBatchBytes || len(events) == MaxBatch) {
			if err := flush(); err != nil {
				return err
			}
		}
		events, size = append(events, e), size+len(r)+1
	}
	return flush()
}

func (s *Shipper) sendBatch(ctx context.Context, batch gen.EventBatch) error {
	res, err := s.opts.Sender.Send(ctx, batch)
	if err != nil {
		return fmt.Errorf("send batch: %w", err)
	}
	s.m.events.WithLabelValues("shipped").Add(float64(res.Accepted + res.Duplicates))
	if len(res.Rejected) > 0 {
		s.m.events.WithLabelValues("rejected").Add(float64(len(res.Rejected)))
		s.opts.Log.WarnContext(ctx, "control plane rejected events", obs.KeyBatch, batch.BatchId,
			"rejected", len(res.Rejected), "first_reason", res.Rejected[0].Reason)
	}
	return nil
}

func (s *Shipper) updateDepth() {
	n, size, err := s.opts.Spool.Depth()
	if err == nil {
		s.m.spoolSegments.Set(float64(n))
		s.m.spoolBytes.Set(float64(size))
	}
}

// HTTPSender sends batches with the generated API client and an edge
// token.
type HTTPSender struct {
	client *gen.ClientWithResponses
	server string
}

// NewHTTPSender returns a Sender for the control plane at server, using
// httpClient (which carries the control plane's CA) and token.
func NewHTTPSender(server string, httpClient *http.Client, token secret.String) (*HTTPSender, error) {
	c, err := gen.NewClientWithResponses(server, gen.WithHTTPClient(httpClient),
		gen.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer "+token.Reveal())
			return nil
		}))
	if err != nil {
		return nil, fmt.Errorf("control plane client: %w", err)
	}
	return &HTTPSender{client: c, server: server}, nil
}

// sendTimeout bounds one delivery.
const sendTimeout = 30 * time.Second

// Send implements Sender.
func (h *HTTPSender) Send(ctx context.Context, batch gen.EventBatch) (gen.IngestResult, error) {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	resp, err := h.client.IngestEventsWithResponse(ctx, batch)
	if err != nil {
		return gen.IngestResult{}, fmt.Errorf("%s: %w", h.server, err)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		detail := ""
		var p gen.Problem
		if json.Unmarshal(resp.Body, &p) == nil && p.Detail != nil {
			detail = ": " + *p.Detail
		}
		return gen.IngestResult{}, fmt.Errorf("%s answered %d%s: %w", h.server, resp.StatusCode(), detail, errRefused)
	}
	return *resp.JSON200, nil
}

var errRefused = errors.New("not accepted")
