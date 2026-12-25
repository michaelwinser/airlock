package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/git-pkgs/purl"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/policy"
)

// ListApprovals implements gen.StrictServerInterface.
func (s *server) ListApprovals(ctx context.Context, req gen.ListApprovalsRequestObject) (gen.ListApprovalsResponseObject, error) {
	state := policy.ApprovalOpen
	if req.Params.State != nil {
		state = string(*req.Params.State)
	}
	limit := 100
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	after := ""
	if req.Params.Cursor != nil {
		after = *req.Params.Cursor
	}
	reqs, next, err := s.policy.Approvals(ctx, state, after, limit)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	out := gen.ListApprovals200JSONResponse{Items: make([]gen.ApprovalRequest, 0, len(reqs))}
	for _, r := range reqs {
		out.Items = append(out.Items, approvalOut(r))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return out, nil
}

// GetApproval implements gen.StrictServerInterface.
func (s *server) GetApproval(ctx context.Context, req gen.GetApprovalRequestObject) (gen.GetApprovalResponseObject, error) {
	key := req.Id
	if !strings.HasPrefix(key, policy.ApprovalPrefix) {
		pkg, version, err := versionOf(key)
		if err != nil {
			return nil, err
		}
		key = pkg + "@" + version
	}
	r, err := s.policy.Approval(ctx, key)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.GetApproval200JSONResponse(approvalOut(r)), nil
}

// RequestApproval implements gen.StrictServerInterface.
func (s *server) RequestApproval(ctx context.Context, req gen.RequestApprovalRequestObject) (gen.RequestApprovalResponseObject, error) {
	if s.catalog == nil {
		return nil, errors.New("asking for approval needs the catalog")
	}
	pkg, version, err := versionOf(req.Body.Purl)
	if err != nil {
		return nil, err
	}
	eco, _, _ := strings.Cut(strings.TrimPrefix(pkg, "pkg:"), "/")
	ids, err := s.catalog.Record(ctx, []catalog.Seen{{Ecosystem: eco, Package: pkg, Version: version, At: s.clock.Now().UTC()}})
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	id, ok := ids[catalog.VersionKey{Package: pkg, Version: version}]
	if !ok {
		return nil, fmt.Errorf("the catalog did not record %s@%s", pkg, version)
	}
	by, err := attributed(ctx, req.Body.By)
	if err != nil {
		return nil, err
	}
	r, err := s.policy.RequestApproval(ctx, actor(ctx), policy.Ask{VersionID: id, PURL: pkg + "@" + version, By: by, Reason: req.Body.Reason})
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.RequestApproval200JSONResponse(approvalOut(r)), nil
}

// DecideApproval implements gen.StrictServerInterface.
func (s *server) DecideApproval(ctx context.Context, req gen.DecideApprovalRequestObject) (gen.DecideApprovalResponseObject, error) {
	pkg, version, err := versionOf(req.Body.Purl)
	if err != nil {
		return nil, err
	}
	by, err := attributed(ctx, req.Body.By)
	if err != nil {
		return nil, err
	}
	d := policy.ApprovalDecision{PURL: pkg + "@" + version, Approve: req.Body.Decision == gen.ApprovalDecisionDecisionApprove, By: by, MayDecide: approverCheck(ctx)}
	if req.Body.Reason != nil {
		d.Reason = *req.Body.Reason
	}
	r, err := s.policy.DecideApproval(ctx, actor(ctx), d)
	if errors.Is(err, policy.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s has no approval request; ask for it first (airlockctl request)", err, d.PURL)
	}
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.DecideApproval200JSONResponse(approvalOut(r)), nil
}

// versionOf reads a versioned package URL of a governed ecosystem in the
// catalog's spelling, as admission writes it.
func versionOf(s string) (pkg, version string, err error) {
	p, perr := purl.Parse(s)
	switch {
	case perr != nil || p.Type == "" || p.Name == "":
		return "", "", &badRequest{fmt.Errorf("%q is not a package URL, such as pkg:npm/lodash@4.17.21", s)}
	case p.Version == "":
		return "", "", &badRequest{fmt.Errorf("%q has no version: approvals are per version, such as %s@1.0.0", s, s)}
	case !slices.Contains(policy.Ecosystems, p.Type):
		return "", "", &badRequest{fmt.Errorf("%q: policy governs %s packages", s, strings.Join(policy.Ecosystems, ", "))}
	}
	version = p.Version
	p.Version, p.Qualifiers, p.Subpath = "", nil, ""
	return p.ComparisonForm().String(), version, nil
}

func approvalOut(r policy.ApprovalRequest) gen.ApprovalRequest {
	out := gen.ApprovalRequest{
		Id: r.ID, Purl: r.PURL, State: gen.ApprovalRequestState(r.State), Rules: r.Rules, Groups: r.Groups, OpenedAt: r.OpenedAt,
		RequestedBy: opt(r.RequestedBy), Reason: opt(r.Reason), DecidedBy: opt(r.DecidedBy), DecidedReason: opt(r.DecidedReason),
	}
	if !r.DecidedAt.IsZero() {
		out.DecidedAt = &r.DecidedAt
	}
	return out
}

func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// ApprovalWebhookEvent encodes an approval.* event as the API's
// WebhookEvent.
func ApprovalWebhookEvent(id, eventType string, at time.Time, r policy.ApprovalRequest) ([]byte, error) {
	a := approvalOut(r)
	b, err := json.Marshal(gen.WebhookEvent{Id: id, Type: gen.WebhookEventType(eventType), OccurredAt: at.UTC(), Approval: &a})
	if err != nil {
		return nil, fmt.Errorf("encode webhook event: %w", err)
	}
	return b, nil
}
