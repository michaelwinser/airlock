package api

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/git-pkgs/purl"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/policy"
)

// ListWaivers implements gen.StrictServerInterface.
func (s *server) ListWaivers(ctx context.Context, req gen.ListWaiversRequestObject) (gen.ListWaiversResponseObject, error) {
	ws, err := s.policy.Waivers(ctx, req.Params.All != nil && *req.Params.All)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	out := gen.ListWaivers200JSONResponse{Items: make([]gen.Waiver, 0, len(ws))}
	for _, w := range ws {
		out.Items = append(out.Items, waiverOut(w))
	}
	return out, nil
}

// AddWaiver implements gen.StrictServerInterface.
func (s *server) AddWaiver(ctx context.Context, req gen.AddWaiverRequestObject) (gen.AddWaiverResponseObject, error) {
	p, err := waivable(req.Body.Purl)
	if err != nil {
		return nil, err
	}
	by, err := attributed(ctx, req.Body.By)
	if err != nil {
		return nil, err
	}
	w, err := s.policy.AddWaiver(ctx, actor(ctx), policy.NewWaiver{
		PURL: p, Rules: req.Body.Rules, Reason: req.Body.Reason, By: by, ExpiresAt: req.Body.ExpiresAt,
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.AddWaiver201JSONResponse(waiverOut(w)), nil
}

// GetWaiver implements gen.StrictServerInterface.
func (s *server) GetWaiver(ctx context.Context, req gen.GetWaiverRequestObject) (gen.GetWaiverResponseObject, error) {
	w, err := s.policy.Waiver(ctx, req.Id)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.GetWaiver200JSONResponse(waiverOut(w)), nil
}

// RevokeWaiver implements gen.StrictServerInterface.
func (s *server) RevokeWaiver(ctx context.Context, req gen.RevokeWaiverRequestObject) (gen.RevokeWaiverResponseObject, error) {
	by, err := attributed(ctx, req.Body.By)
	if err != nil {
		return nil, err
	}
	w, err := s.policy.RevokeWaiver(ctx, actor(ctx), req.Id, by)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.RevokeWaiver200JSONResponse(waiverOut(w)), nil
}

// waivable reads a package URL a waiver can cover: a version, or every
// version of a package, of a governed ecosystem, in the catalog's
// spelling.
func waivable(s string) (string, error) {
	p, err := purl.Parse(s)
	switch {
	case err != nil || p.Type == "" || p.Name == "":
		return "", &badRequest{fmt.Errorf("%q is not a package URL, such as pkg:npm/lodash or pkg:npm/lodash@4.17.21", s)}
	case !slices.Contains(policy.Ecosystems, p.Type):
		return "", &badRequest{fmt.Errorf("%q: policy governs %s packages", s, strings.Join(policy.Ecosystems, ", "))}
	}
	version := p.Version
	p.Version, p.Qualifiers, p.Subpath = "", nil, ""
	out := p.ComparisonForm().String()
	if version != "" {
		out += "@" + version
	}
	return out, nil
}

func waiverOut(w policy.Waiver) gen.Waiver {
	out := gen.Waiver{
		Id: w.ID, Purl: w.PURL, Rules: w.Rules, Reason: w.Reason, CreatedBy: w.CreatedBy, CreatedAt: w.CreatedAt,
		ExpiresAt: w.ExpiresAt, State: gen.WaiverState(w.State), RevokedBy: opt(w.RevokedBy),
	}
	if !w.RevokedAt.IsZero() {
		out.RevokedAt = &w.RevokedAt
	}
	return out
}

// WaiverWebhookEvent encodes a waiver.* event as the API's WebhookEvent.
func WaiverWebhookEvent(id, eventType string, at time.Time, w policy.Waiver) ([]byte, error) {
	g := waiverOut(w)
	b, err := json.Marshal(gen.WebhookEvent{Id: id, Type: gen.WebhookEventType(eventType), OccurredAt: at.UTC(), Waiver: &g})
	if err != nil {
		return nil, fmt.Errorf("encode webhook event: %w", err)
	}
	return b, nil
}

// DecisionWebhookEvent encodes a decision.changed webhook body.
func DecisionWebhookEvent(id string, c policy.DecisionChange) ([]byte, error) {
	d := gen.DecisionChange{Purl: c.PURL, State: gen.DecisionChangeState(c.To), Cause: c.Cause, Rules: c.Rules}
	if d.Rules == nil {
		d.Rules = []string{}
	}
	if c.From != "" {
		from := gen.DecisionChangePreviousState(c.From)
		d.PreviousState = &from
	}
	b, err := json.Marshal(gen.WebhookEvent{Id: id, Type: gen.WebhookEventTypeDecisionChanged, OccurredAt: c.At.UTC(), Decision: &d})
	if err != nil {
		return nil, fmt.Errorf("encode webhook event: %w", err)
	}
	return b, nil
}
