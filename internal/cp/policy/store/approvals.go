package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/audit"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// CauseApproval is the cause decision events record when an approver
// approved or denied the version.
const CauseApproval = "approval" // as decide.CauseApproval

// OnRedecide sets what runs in the transaction of an approval decision:
// having the version decided again.
func (s *Store) OnRedecide(f func(ctx context.Context, tx pgx.Tx, versionIDs []int64, cause string) error) {
	s.redecide = f
}

// OnApprovalChange sets what runs in the transaction that opens or
// decides approval requests: telling webhooks.
func (s *Store) OnApprovalChange(f func(ctx context.Context, tx pgx.Tx, changes []policy.ApprovalChange) error) {
	s.approvalChanged = f
}

func (s *Store) tellApprovals(ctx context.Context, tx pgx.Tx, changes []policy.ApprovalChange) error {
	if s.approvalChanged == nil || len(changes) == 0 {
		return nil
	}
	return s.approvalChanged(ctx, tx, changes)
}

// Approvals implements policy.Service.
func (s *Store) Approvals(ctx context.Context, state, after string, limit int) ([]policy.ApprovalRequest, string, error) {
	cursor := pgtype.UUID{Valid: true} // the zero UUID: from the start
	if after != "" {
		var err error
		if cursor, err = postgres.UUID(strings.TrimPrefix(after, policy.ApprovalPrefix)); err != nil {
			return nil, "", fmt.Errorf("%w: bad cursor", policy.ErrInvalidApproval)
		}
	}
	rows, err := query.New(s.pool).ListApprovals(ctx, query.ListApprovalsParams{State: state, After: cursor, Lim: int32(min(limit, 500)) + 1}) //nolint:gosec // G115: at most 501.
	if err != nil {
		return nil, "", fmt.Errorf("list approval requests: %w", err)
	}
	out := make([]policy.ApprovalRequest, 0, len(rows))
	for _, r := range rows {
		out = append(out, approvalOut(r))
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].ID
	}
	return out, next, nil
}

// Approval implements policy.Service.
func (s *Store) Approval(ctx context.Context, purlOrID string) (policy.ApprovalRequest, error) {
	q := query.New(s.pool)
	var (
		row query.PolicyApprovalRequest
		err error
	)
	if id, ok := strings.CutPrefix(purlOrID, policy.ApprovalPrefix); ok {
		u, uerr := postgres.UUID(id)
		if uerr != nil {
			return policy.ApprovalRequest{}, policy.ErrNotFound
		}
		row, err = q.ApprovalByID(ctx, u)
	} else {
		row, err = q.ApprovalByPURL(ctx, purlOrID)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return policy.ApprovalRequest{}, policy.ErrNotFound
	}
	if err != nil {
		return policy.ApprovalRequest{}, fmt.Errorf("read approval request: %w", err)
	}
	return approvalOut(row), nil
}

// auditApproval is what the audit log records of a request or decision.
type auditApproval struct {
	ID     string `json:"id"`
	State  string `json:"state"`
	By     string `json:"by"`
	Reason string `json:"reason,omitempty"`
}

// RequestApproval implements policy.Service.
func (s *Store) RequestApproval(ctx context.Context, actor string, a policy.Ask) (policy.ApprovalRequest, error) {
	if strings.TrimSpace(a.By) == "" || strings.TrimSpace(a.Reason) == "" {
		return policy.ApprovalRequest{}, fmt.Errorf("%w: asking for a version needs your name and a reason", policy.ErrInvalidApproval)
	}
	id, err := postgres.UUID(s.ids.New())
	if err != nil {
		return policy.ApprovalRequest{}, err //nolint:wrapcheck // Says what is wrong.
	}
	var out policy.ApprovalRequest
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		now := pgtype.Timestamptz{Time: s.clk.Now().UTC(), Valid: true}
		row, err := q.RequestApproval(ctx, query.RequestApprovalParams{
			ID: id, VersionID: a.VersionID, Purl: a.PURL, RequestedBy: text(a.By), Reason: text(a.Reason), OpenedAt: now,
		})
		if errors.Is(err, pgx.ErrNoRows) { // Decided already: nothing to ask.
			row, err = q.ApprovalByVersion(ctx, a.VersionID)
			if err == nil {
				out = approvalOut(row)
			}
			return err //nolint:wrapcheck // Wrapped below.
		}
		if err != nil {
			return err //nolint:wrapcheck // Wrapped below.
		}
		out = approvalOut(row)
		if err := audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: now.Time, Actor: actor, Action: "approval.request", Target: "version:" + a.PURL,
			After: auditApproval{ID: out.ID, State: out.State, By: a.By, Reason: a.Reason},
		}); err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		if row.ID != id { // One was open already: it is not new.
			return nil
		}
		return s.tellApprovals(ctx, tx, []policy.ApprovalChange{{Request: out, Opened: true}})
	})
	if err != nil {
		return policy.ApprovalRequest{}, fmt.Errorf("ask for approval of %s: %w", a.PURL, err)
	}
	return out, nil
}

// DecideApproval implements policy.Service.
func (s *Store) DecideApproval(ctx context.Context, actor string, d policy.ApprovalDecision) (policy.ApprovalRequest, error) {
	if strings.TrimSpace(d.By) == "" {
		return policy.ApprovalRequest{}, fmt.Errorf("%w: approving or denying needs your name", policy.ErrInvalidApproval)
	}
	if !d.Approve && strings.TrimSpace(d.Reason) == "" {
		return policy.ApprovalRequest{}, fmt.Errorf("%w: denying needs a reason", policy.ErrInvalidApproval)
	}
	state := policy.ApprovalDenied
	if d.Approve {
		state = policy.ApprovalApproved
	}
	var out policy.ApprovalRequest
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		old, err := q.ApprovalByPURL(ctx, d.PURL)
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.ErrNotFound
		}
		if err != nil {
			return err //nolint:wrapcheck // Wrapped below.
		}
		now := pgtype.Timestamptz{Time: s.clk.Now().UTC(), Valid: true}
		row, err := q.DecideApproval(ctx, query.DecideApprovalParams{State: state, DecidedBy: text(d.By), DecidedReason: text(d.Reason), DecidedAt: now, ID: old.ID})
		if err != nil {
			return err //nolint:wrapcheck // Wrapped below.
		}
		out = approvalOut(row)
		before := approvalOut(old)
		if err := audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: now.Time, Actor: actor, Action: "approval." + map[bool]string{true: "approve", false: "deny"}[d.Approve],
			Target: "version:" + d.PURL,
			Before: auditApproval{ID: before.ID, State: before.State, By: before.DecidedBy, Reason: before.DecidedReason},
			After:  auditApproval{ID: out.ID, State: out.State, By: d.By, Reason: d.Reason},
		}); err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		if s.redecide != nil {
			if err := s.redecide(ctx, tx, []int64{row.VersionID}, CauseApproval); err != nil {
				return err
			}
		}
		return s.tellApprovals(ctx, tx, []policy.ApprovalChange{{Request: out}})
	})
	if errors.Is(err, policy.ErrNotFound) {
		return policy.ApprovalRequest{}, policy.ErrNotFound
	}
	if err != nil {
		return policy.ApprovalRequest{}, fmt.Errorf("decide approval of %s: %w", d.PURL, err)
	}
	return out, nil
}

// Exemptions returns what approvers decided about versions, by version
// ID; versions without a decided request are absent.
func (s *Store) Exemptions(ctx context.Context, versionIDs []int64) (map[int64]rules.Exemption, error) {
	rows, err := query.New(s.pool).ApprovalsOf(ctx, versionIDs)
	if err != nil {
		return nil, fmt.Errorf("read approvals: %w", err)
	}
	out := make(map[int64]rules.Exemption, len(rows))
	for _, r := range rows {
		out[r.VersionID] = rules.Exemption{Approved: r.State == policy.ApprovalApproved, Rejected: r.State == policy.ApprovalDenied}
	}
	return out, nil
}

// openApprovals opens a request for each verdict that is pending by an
// enforce approval rule and has none, in Record's transaction, and
// returns those opened.
func (s *Store) openApprovals(ctx context.Context, q *query.Queries, verdicts []policy.Verdict, now pgtype.Timestamptz) ([]policy.ApprovalChange, error) {
	var p query.OpenApprovalsParams
	for _, v := range verdicts {
		if v.Outcome.State != rules.Pending {
			continue
		}
		id, err := postgres.UUID(s.ids.New())
		if err != nil {
			return nil, err //nolint:wrapcheck // Says what is wrong.
		}
		var rs []string
		for _, m := range v.Outcome.Matches {
			if m.Effect == rules.EffectRequire && m.Mode == rules.ModeEnforce && m.Satisfied == "" {
				rs = append(rs, m.Rule)
			}
		}
		p.Ids = append(p.Ids, id)
		p.VersionIds = append(p.VersionIds, v.VersionID)
		p.Purls = append(p.Purls, v.PURL)
		p.Rules = append(p.Rules, strings.Join(rs, " ")) // Rule IDs have no spaces.
		p.Groups = append(p.Groups, strings.Join(v.Groups, " "))
	}
	if len(p.Ids) == 0 {
		return nil, nil
	}
	p.OpenedAt = now
	rows, err := q.OpenApprovals(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("open approval requests: %w", err)
	}
	out := make([]policy.ApprovalChange, 0, len(rows))
	for _, r := range rows {
		out = append(out, policy.ApprovalChange{Request: approvalOut(r), Opened: true})
	}
	slices.SortFunc(out, func(a, b policy.ApprovalChange) int { return strings.Compare(a.Request.PURL, b.Request.PURL) })
	return out, nil
}

// approved is the approved versions as snapshots carry them.
func approved(ctx context.Context, q *query.Queries) ([]approvedVersion, error) {
	rows, err := q.DecidedApprovals(ctx)
	if err != nil {
		return nil, fmt.Errorf("read approvals: %w", err)
	}
	var out []approvedVersion
	for _, r := range rows {
		if r.State != policy.ApprovalApproved {
			continue
		}
		reason := "approved by " + r.DecidedBy.String
		if r.DecidedReason.String != "" {
			reason += ": " + r.DecidedReason.String
		}
		out = append(out, approvedVersion{PURL: r.Purl, Reason: reason})
	}
	return out, nil
}

type approvedVersion struct{ PURL, Reason string }

func approvalOut(r query.PolicyApprovalRequest) policy.ApprovalRequest {
	return policy.ApprovalRequest{
		ID: policy.ApprovalPrefix + postgres.ULID(r.ID), VersionID: r.VersionID, PURL: r.Purl, State: r.State,
		Rules: nonNil(r.Rules), Groups: nonNil(r.Groups), RequestedBy: r.RequestedBy.String, Reason: r.Reason.String,
		OpenedAt: r.OpenedAt.Time, DecidedBy: r.DecidedBy.String, DecidedReason: r.DecidedReason.String, DecidedAt: r.DecidedAt.Time,
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func text(s string) pgtype.Text { return pgtype.Text{String: s, Valid: s != ""} }
