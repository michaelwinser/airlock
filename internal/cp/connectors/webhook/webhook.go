// Package webhook delivers events to the configured webhook URL (ROADMAP
// M3, webhook v1): one POST per event, from a job queued in the
// transaction that produced it, retried with backoff until it gets a 2xx.
// Delivery is at least once; receivers deduplicate by the event ID, which
// is also sent as the Airlock-Delivery header.
package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/connectors"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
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

// Payload is what a delivery job carries.
type Payload struct {
	Event connectors.Event `json:"event"`
}

// Sender queues and delivers events to one URL.
type Sender struct {
	url   string
	hc    *http.Client
	queue jobs.Enqueuer
	agent string
}

var _ connectors.Notifier = (*Sender)(nil)

// New returns a Sender for url. agent is the User-Agent it sends.
func New(url string, hc *http.Client, queue jobs.Enqueuer, agent string) *Sender {
	return &Sender{url: url, hc: hc, queue: queue, agent: agent}
}

// Notify queues one delivery job per event in db's transaction.
func (s *Sender) Notify(ctx context.Context, db jobs.DB, events []connectors.Event) error {
	for _, e := range events {
		if err := s.queue.Enqueue(ctx, db, jobs.Spec{Kind: KindDeliver, Key: e.ID, Payload: Payload{Event: e}}); err != nil {
			return fmt.Errorf("queue webhook %s: %w", e.ID, err)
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(p.Event.Body))
	if err != nil {
		return fmt.Errorf("webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", s.agent)
	req.Header.Set("Airlock-Event", p.Event.Type)
	req.Header.Set("Airlock-Delivery", p.Event.ID)
	resp, err := s.hc.Do(req)
	if err != nil {
		return fmt.Errorf("webhook %s: %w", p.Event.ID, err)
	}
	defer func() { _ = resp.Body.Close() }() // Nothing to do about a failed close.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook %s: %w: the receiver answered %s", p.Event.ID, errRefused, resp.Status)
	}
	return nil
}

var errRefused = errors.New("not delivered")
