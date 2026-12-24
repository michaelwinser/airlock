// Package webhook delivers events to the configured endpoints
// (docs/webhooks.md): one POST per event and endpoint that wants it, from
// a job queued in the transaction that produced the event, retried with
// backoff until it gets a 2xx. Deliveries to an endpoint with a secret are
// signed per Standard Webhooks (DESIGN §7.6, ADR-0018). Delivery is at
// least once; receivers deduplicate by the event ID, which is sent as
// webhook-id and Airlock-Delivery.
package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/connectors"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/shared/clock"
)

// KindDeliver is the job that POSTs one event.
const KindDeliver = "webhook.deliver"

const (
	timeout     = 30 * time.Second
	maxAttempts = 10 // about 8.5 hours, with backoff from 30 s doubling to 1 h
	backoff     = 30 * time.Second
	// maxBody is how much of an answer is read, so the connection can be
	// reused; the rest is dropped.
	maxBody = 64 << 10
)

// Default names the endpoint configured as webhooks.url. Deliveries
// queued before M7 carry no endpoint and go to it.
const Default = connectors.DefaultWebhook

// Payload is what a delivery job carries.
type Payload struct {
	Event    connectors.Event `json:"event"`
	Endpoint string           `json:"endpoint,omitempty"`
}

// Endpoint is one receiver.
type Endpoint struct {
	Name string
	URL  string
	// Key signs deliveries; nil sends them unsigned.
	Key []byte
	// Events are the types it wants: exact names, a prefix such as
	// finding.*, or *. Empty wants every event.
	Events []string
}

// Wants reports whether e wants events of type typ.
func (e Endpoint) Wants(typ string) bool {
	if len(e.Events) == 0 {
		return true
	}
	for _, p := range e.Events {
		if p == "*" || p == typ {
			return true
		}
		if pre, ok := strings.CutSuffix(p, "*"); ok && strings.HasPrefix(typ, pre) {
			return true
		}
	}
	return false
}

// Sender queues and delivers events to its endpoints.
type Sender struct {
	endpoints map[string]Endpoint
	order     []string
	hc        *http.Client
	queue     jobs.Enqueuer
	agent     string
	clk       clock.Clock
}

var _ connectors.Notifier = (*Sender)(nil)

// New returns a Sender for endpoints, whose names are unique. agent is
// the User-Agent it sends; clk dates signatures.
func New(endpoints []Endpoint, hc *http.Client, queue jobs.Enqueuer, agent string, clk clock.Clock) *Sender {
	s := &Sender{endpoints: make(map[string]Endpoint, len(endpoints)), hc: hc, queue: queue, agent: agent, clk: clk}
	for _, e := range endpoints {
		s.endpoints[e.Name] = e
		s.order = append(s.order, e.Name)
	}
	return s
}

// Notify queues one delivery job per event and endpoint that wants it, in
// db's transaction.
func (s *Sender) Notify(ctx context.Context, db jobs.DB, events []connectors.Event) error {
	for _, e := range events {
		for _, name := range s.order {
			if !s.endpoints[name].Wants(e.Type) {
				continue
			}
			spec := jobs.Spec{Kind: KindDeliver, Key: e.ID + " " + name, Payload: Payload{Event: e, Endpoint: name}}
			if err := s.queue.Enqueue(ctx, db, spec); err != nil {
				return fmt.Errorf("queue webhook %s to %s: %w", e.ID, name, err)
			}
		}
	}
	return nil
}

// Kind is the delivery job.
func (s *Sender) Kind() jobs.Kind {
	return jobs.Kind{Name: KindDeliver, Timeout: timeout, MaxAttempts: maxAttempts, Backoff: backoff, Handle: s.deliver}
}

func (s *Sender) deliver(ctx context.Context, j jobs.Job) error {
	var p Payload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return fmt.Errorf("webhook job payload: %w", err)
	}
	if p.Endpoint == "" {
		p.Endpoint = Default
	}
	ep, ok := s.endpoints[p.Endpoint]
	if !ok {
		// Kept until the endpoint is configured again, or it runs out of
		// attempts; dropping it would lose the event without a trace.
		return fmt.Errorf("webhook %s: %w: endpoint %q is not configured", p.Event.ID, errRefused, p.Endpoint)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.URL, bytes.NewReader(p.Event.Body))
	if err != nil {
		return fmt.Errorf("webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", s.agent)
	req.Header.Set("Airlock-Event", p.Event.Type)
	req.Header.Set("Airlock-Delivery", p.Event.ID)
	req.Header.Set("webhook-id", p.Event.ID)
	if ep.Key != nil {
		at := s.clk.Now()
		req.Header.Set("webhook-timestamp", strconv.FormatInt(at.Unix(), 10))
		req.Header.Set("webhook-signature", Sign(ep.Key, p.Event.ID, at, p.Event.Body))
	}
	resp, err := s.hc.Do(req)
	if err != nil {
		return fmt.Errorf("webhook %s to %s: %w", p.Event.ID, ep.Name, err)
	}
	defer func() { _ = resp.Body.Close() }() // Nothing to do about a failed close.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook %s to %s: %w: the receiver answered %s", p.Event.ID, ep.Name, errRefused, resp.Status)
	}
	return nil
}

var errRefused = errors.New("not delivered")
