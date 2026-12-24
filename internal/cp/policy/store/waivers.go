package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/audit"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// OnWaiverChange sets what runs in the transaction that adds, revokes or
// expires waivers, or warns of their expiry: telling webhooks.
func (s *Store) OnWaiverChange(f func(ctx context.Context, tx pgx.Tx, changes []policy.WaiverChange) error) {
	s.waiverChanged = f
}

// OnWaiverDue sets what runs in the transaction that adds a waiver, for
// each time it needs a sweep: when its expiry warning is due and when it
// expires, so neither waits for the next periodic sweep.
func (s *Store) OnWaiverDue(f func(ctx context.Context, tx pgx.Tx, at time.Time) error) {
	s.waiverDue = f
}

func (s *Store) tellWaivers(ctx context.Context, tx pgx.Tx, changes []policy.WaiverChange) error {
	if s.waiverChanged == nil || len(changes) == 0 {
		return nil
	}
	return s.waiverChanged(ctx, tx, changes)
}

// auditWaiver is what the audit log records of a waiver.
type auditWaiver struct {
	ID        string    `json:"id"`
	PURL      string    `json:"purl"`
	Rules     []string  `json:"rules"`
	Reason    string    `json:"reason"`
	By        string    `json:"by"`
	ExpiresAt time.Time `json:"expires_at"`
	State     string    `json:"state"`
}

func auditOf(w policy.Waiver, by string) auditWaiver {
	return auditWaiver{ID: w.ID, PURL: w.PURL, Rules: w.Rules, Reason: w.Reason, By: by, ExpiresAt: w.ExpiresAt, State: w.State}
}

// AddWaiver implements policy.Service.
func (s *Store) AddWaiver(ctx context.Context, actor string, nw policy.NewWaiver) (policy.Waiver, error) {
	now := s.clk.Now().UTC()
	if err := s.checkWaiver(ctx, nw, now); err != nil {
		return policy.Waiver{}, err
	}
	id, err := postgres.UUID(s.ids.New())
	if err != nil {
		return policy.Waiver{}, err //nolint:wrapcheck // Says what is wrong.
	}
	rs := slices.Clone(nw.Rules)
	slices.Sort(rs)
	var out policy.Waiver
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		row, err := q.InsertWaiver(ctx, query.InsertWaiverParams{
			ID: id, Purl: nw.PURL, Rules: slices.Compact(rs), Reason: nw.Reason, CreatedBy: nw.By,
			CreatedAt: ts(now), ExpiresAt: ts(nw.ExpiresAt.UTC()),
		})
		if err != nil {
			return err //nolint:wrapcheck // Wrapped below.
		}
		out = waiverOut(row, now)
		if err := audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: now, Actor: actor, Action: "waiver.add", Target: "waiver:" + out.ID, After: auditOf(out, nw.By),
		}); err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		// Sweep when the warning is due (now, if that has passed) and at
		// expiry.
		for _, at := range []time.Time{maxTime(out.ExpiresAt.Add(-policy.WaiverWarning), now), out.ExpiresAt} {
			if s.waiverDue != nil {
				if err := s.waiverDue(ctx, tx, at); err != nil {
					return err
				}
			}
		}
		return s.waiverDone(ctx, tx, []policy.WaiverChange{{Waiver: out, Event: policy.EventWaiverAdded}})
	})
	if err != nil {
		return policy.Waiver{}, fmt.Errorf("add waiver for %s: %w", nw.PURL, err)
	}
	return out, nil
}

// checkWaiver checks a new waiver: a name and reason, rules in force,
// and an expiry in the future within MaxWaiver.
func (s *Store) checkWaiver(ctx context.Context, nw policy.NewWaiver, now time.Time) error {
	var problems []string
	if strings.TrimSpace(nw.By) == "" {
		problems = append(problems, "it needs your name")
	}
	if strings.TrimSpace(nw.Reason) == "" {
		problems = append(problems, "it needs a reason")
	}
	switch {
	case !nw.ExpiresAt.After(now):
		problems = append(problems, "it must expire in the future")
	case nw.ExpiresAt.Sub(now) > policy.MaxWaiver:
		problems = append(problems, "it can last at most 365 days")
	}
	if len(nw.Rules) == 0 {
		problems = append(problems, "it must name the rules it waives")
	}
	ps, err := s.Policies(ctx)
	if err != nil {
		return err
	}
	inForce := map[string]bool{}
	for _, p := range ps {
		for _, r := range p.Rules {
			inForce[r.ID] = true
		}
	}
	for _, r := range nw.Rules {
		if !inForce[r] {
			problems = append(problems, fmt.Sprintf("no rule %q is in force (rules are named policy/rule)", r))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", policy.ErrInvalidWaiver, strings.Join(problems, "; "))
	}
	return nil
}

// Waivers implements policy.Service.
func (s *Store) Waivers(ctx context.Context, all bool) ([]policy.Waiver, error) {
	now := s.clk.Now().UTC()
	rows, err := query.New(s.pool).ListWaivers(ctx, query.ListWaiversParams{ActiveOnly: !all, Now: ts(now)})
	if err != nil {
		return nil, fmt.Errorf("list waivers: %w", err)
	}
	out := make([]policy.Waiver, 0, len(rows))
	for _, r := range rows {
		out = append(out, waiverOut(r, now))
	}
	return out, nil
}

// Waiver implements policy.Service.
func (s *Store) Waiver(ctx context.Context, id string) (policy.Waiver, error) {
	u, err := postgres.UUID(strings.TrimPrefix(id, policy.WaiverPrefix))
	if err != nil {
		return policy.Waiver{}, policy.ErrNotFound
	}
	row, err := query.New(s.pool).WaiverByID(ctx, u)
	if errors.Is(err, pgx.ErrNoRows) {
		return policy.Waiver{}, policy.ErrNotFound
	}
	if err != nil {
		return policy.Waiver{}, fmt.Errorf("read waiver: %w", err)
	}
	return waiverOut(row, s.clk.Now()), nil
}

// RevokeWaiver implements policy.Service.
func (s *Store) RevokeWaiver(ctx context.Context, actor, id, by string) (policy.Waiver, error) {
	if strings.TrimSpace(by) == "" {
		return policy.Waiver{}, fmt.Errorf("%w: revoking needs your name", policy.ErrInvalidWaiver)
	}
	u, err := postgres.UUID(strings.TrimPrefix(id, policy.WaiverPrefix))
	if err != nil {
		return policy.Waiver{}, policy.ErrNotFound
	}
	now := s.clk.Now().UTC()
	var out policy.Waiver
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		row, err := q.RevokeWaiver(ctx, query.RevokeWaiverParams{RevokedBy: text(by), RevokedAt: ts(now), ID: u})
		if errors.Is(err, pgx.ErrNoRows) {
			if _, err := q.WaiverByID(ctx, u); errors.Is(err, pgx.ErrNoRows) {
				return policy.ErrNotFound
			}
			return fmt.Errorf("%w: it has expired or been revoked already", policy.ErrInvalidWaiver)
		}
		if err != nil {
			return err //nolint:wrapcheck // Wrapped below.
		}
		out = waiverOut(row, now)
		if err := audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: now, Actor: actor, Action: "waiver.revoke", Target: "waiver:" + out.ID, After: auditOf(out, by),
		}); err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		return s.waiverDone(ctx, tx, []policy.WaiverChange{{Waiver: out, Event: policy.EventWaiverRevoked}})
	})
	if errors.Is(err, policy.ErrNotFound) || errors.Is(err, policy.ErrInvalidWaiver) {
		return policy.Waiver{}, err //nolint:wrapcheck // Ours, and says what is wrong.
	}
	if err != nil {
		return policy.Waiver{}, fmt.Errorf("revoke waiver %s: %w", id, err)
	}
	return out, nil
}

// SweepWaivers warns of waivers that expire within WaiverWarning, once,
// and ends those whose expiry has come: their versions are decided
// again, which restores the state the policy gives them.
func (s *Store) SweepWaivers(ctx context.Context) (int, error) {
	now := s.clk.Now().UTC()
	var n int
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		expiring, err := q.MarkExpiring(ctx, query.MarkExpiringParams{Now: ts(now), Soon: ts(now.Add(policy.WaiverWarning))})
		if err != nil {
			return err //nolint:wrapcheck // Wrapped below.
		}
		expired, err := q.MarkExpired(ctx, ts(now))
		if err != nil {
			return err //nolint:wrapcheck // Wrapped below.
		}
		var changes []policy.WaiverChange
		for _, r := range expiring {
			changes = append(changes, policy.WaiverChange{Waiver: waiverOut(r, now), Event: policy.EventWaiverExpiring})
		}
		for _, r := range expired {
			changes = append(changes, policy.WaiverChange{Waiver: waiverOut(r, now), Event: policy.EventWaiverExpired})
		}
		n = len(changes)
		return s.waiverDone(ctx, tx, changes)
	})
	if err != nil {
		return 0, fmt.Errorf("sweep waivers: %w", err)
	}
	return n, nil
}

// waiverDone has the versions of waivers that came into or went out of
// force decided again, and tells webhooks, in tx.
func (s *Store) waiverDone(ctx context.Context, tx pgx.Tx, changes []policy.WaiverChange) error {
	q := query.New(tx)
	for _, c := range changes {
		if c.Event == policy.EventWaiverExpiring || s.redecide == nil {
			continue
		}
		ids, err := q.DecidedVersionsOf(ctx, c.Waiver.PURL)
		if err != nil {
			return fmt.Errorf("versions of %s: %w", c.Waiver.PURL, err)
		}
		cause := "waiver " + c.Waiver.ID + " " + strings.TrimPrefix(c.Event, "waiver.")
		if err := s.redecide(ctx, tx, ids, cause); err != nil {
			return err
		}
	}
	return s.tellWaivers(ctx, tx, changes)
}

// Exemptions returns what approvers and the waivers in force say about
// versions, by version ID; versions is each one's versioned package URL.
// Versions neither covers are absent.
func (s *Store) Exemptions(ctx context.Context, versions map[int64]string) (map[int64]rules.Exemption, error) {
	ids := make([]int64, 0, len(versions))
	purls := make([]string, 0, 2*len(versions))
	for id, p := range versions {
		ids = append(ids, id)
		purls = append(purls, p, packageOf(p))
	}
	q := query.New(s.pool)
	rows, err := q.ApprovalsOf(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("read approvals: %w", err)
	}
	out := make(map[int64]rules.Exemption, len(rows))
	for _, r := range rows {
		out[r.VersionID] = rules.Exemption{Approved: r.State == policy.ApprovalApproved, Rejected: r.State == policy.ApprovalDenied}
	}
	ws, err := q.ActiveWaiversFor(ctx, query.ActiveWaiversForParams{Now: ts(s.clk.Now().UTC()), Purls: purls})
	if err != nil {
		return nil, fmt.Errorf("read waivers: %w", err)
	}
	if len(ws) == 0 {
		return out, nil
	}
	waived := map[string][]string{}
	for _, w := range ws {
		waived[w.Purl] = append(waived[w.Purl], w.Rules...)
	}
	for id, p := range versions {
		rs := append(slices.Clone(waived[p]), waived[packageOf(p)]...)
		if len(rs) == 0 {
			continue
		}
		slices.Sort(rs)
		ex := out[id]
		ex.Waived = slices.Compact(rs)
		out[id] = ex
	}
	return out, nil
}

// packageOf is a versioned package URL's package.
func packageOf(purl string) string {
	if i := strings.LastIndexByte(purl, '@'); i > 0 {
		return purl[:i]
	}
	return purl
}

func waiverOut(r query.PolicyWaiver, now time.Time) policy.Waiver {
	w := policy.Waiver{
		ID: policy.WaiverPrefix + postgres.ULID(r.ID), PURL: r.Purl, Rules: nonNil(r.Rules), Reason: r.Reason, CreatedBy: r.CreatedBy,
		CreatedAt: r.CreatedAt.Time, ExpiresAt: r.ExpiresAt.Time, RevokedBy: r.RevokedBy.String, RevokedAt: r.RevokedAt.Time,
		State: policy.WaiverActive,
	}
	switch {
	case r.RevokedAt.Valid:
		w.State = policy.WaiverRevoked
	case r.ExpiredAt.Valid || !r.ExpiresAt.Time.After(now):
		w.State = policy.WaiverExpired
	}
	return w
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
