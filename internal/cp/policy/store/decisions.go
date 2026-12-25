package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// Record stores verdicts as decisions in one transaction (ARCH-POL-2): a
// version without a decision gets one, and a decision whose state, shadow
// state or matches differ is updated. Each creation and change is a
// decision event with cause. A pending version without an approval
// request gets one. It returns how many decisions changed.
func (s *Store) Record(ctx context.Context, verdicts []policy.Verdict, cause string) (int, error) {
	if len(verdicts) == 0 {
		return 0, nil
	}
	ids := make([]int64, len(verdicts))
	for i, v := range verdicts {
		ids[i] = v.VersionID
	}
	changed, err := s.recordOnce(ctx, verdicts, ids, cause)
	if isDecisionRace(err) {
		// Another transaction made a first decision for one of these
		// versions since this one read them (FOR UPDATE locks only rows
		// that exist): again, it updates that decision.
		changed, err = s.recordOnce(ctx, verdicts, ids, cause)
	}
	return changed, err
}

// isDecisionRace reports whether err is two first decisions for one
// version colliding.
func isDecisionRace(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505" /* unique_violation */ && pe.ConstraintName == "decisions_version_id_key"
}

func (s *Store) recordOnce(ctx context.Context, verdicts []policy.Verdict, ids []int64, cause string) (int, error) {
	var changed int
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		rows, err := q.DecisionsOf(ctx, ids)
		if err != nil {
			return fmt.Errorf("read decisions: %w", err)
		}
		existing := make(map[int64]query.PolicyDecision, len(rows))
		for _, r := range rows {
			existing[r.VersionID] = r
		}
		now := pgtype.Timestamptz{Time: s.clk.Now().UTC(), Valid: true}
		var news []policy.DecisionChange
		changed, news, err = s.recordAll(ctx, q, verdicts, existing, cause, now)
		if err != nil {
			return err
		}
		if err := putRescans(ctx, q, verdicts, now); err != nil {
			return err
		}
		opened, err := s.openApprovals(ctx, q, verdicts, now)
		if err != nil {
			return err
		}
		if err := s.tellApprovals(ctx, tx, opened); err != nil {
			return err
		}
		if s.decisionChanged == nil || len(news) == 0 {
			return nil
		}
		return s.decisionChanged(ctx, tx, news)
	})
	if err != nil {
		return 0, err //nolint:wrapcheck // Wrapped inside.
	}
	return changed, nil
}

// recordAll records each verdict, returning how many decisions changed
// and the state changes among them.
func (s *Store) recordAll(ctx context.Context, q *query.Queries, verdicts []policy.Verdict, existing map[int64]query.PolicyDecision, cause string, now pgtype.Timestamptz) (int, []policy.DecisionChange, error) {
	var changed int
	var news []policy.DecisionChange
	for _, v := range verdicts {
		ok, err := s.record(ctx, q, v, existing, cause, now)
		if err != nil {
			return 0, nil, err
		}
		if !ok {
			continue
		}
		changed++
		if c, ok := stateChange(v, existing, cause, now.Time); ok {
			news = append(news, c)
		}
	}
	return changed, news, nil
}

func (s *Store) record(ctx context.Context, q *query.Queries, v policy.Verdict, existing map[int64]query.PolicyDecision, cause string, now pgtype.Timestamptz) (bool, error) {
	matches := v.Outcome.Matches
	if matches == nil {
		matches = []rules.Match{}
	}
	mj, err := json.Marshal(matches)
	if err != nil {
		return false, fmt.Errorf("encode matches: %w", err)
	}
	ev := query.InsertDecisionEventParams{ToState: v.Outcome.State, ToShadow: v.Outcome.Shadow, Matches: mj, Cause: cause, At: now}
	old, ok := existing[v.VersionID]
	switch {
	case !ok:
		id, err := postgres.UUID(s.ids.New())
		if err != nil {
			return false, err //nolint:wrapcheck // Says what is wrong.
		}
		if err := q.InsertDecision(ctx, query.InsertDecisionParams{
			ID: id, VersionID: v.VersionID, Purl: v.PURL, State: v.Outcome.State, ShadowState: v.Outcome.Shadow, Matches: mj, CreatedAt: now,
		}); err != nil {
			return false, fmt.Errorf("record decision on %s: %w", v.PURL, err)
		}
		ev.DecisionID = id
	case old.State == v.Outcome.State && old.ShadowState == v.Outcome.Shadow && sameMatches(old.Matches, matches):
		return false, nil
	default:
		if err := q.UpdateDecision(ctx, query.UpdateDecisionParams{
			ID: old.ID, State: v.Outcome.State, ShadowState: v.Outcome.Shadow, Matches: mj, UpdatedAt: now,
		}); err != nil {
			return false, fmt.Errorf("update decision on %s: %w", v.PURL, err)
		}
		ev.DecisionID = old.ID
		ev.FromState = pgtype.Text{String: old.State, Valid: true}
		ev.FromShadow = pgtype.Text{String: old.ShadowState, Valid: true}
	}
	if err := q.InsertDecisionEvent(ctx, ev); err != nil {
		return false, fmt.Errorf("record decision event on %s: %w", v.PURL, err)
	}
	return true, nil
}

// stateChange is v as a decision.changed event, if its state is news: it
// differs from the decision before, or it is a first decision that is
// not allowed.
func stateChange(v policy.Verdict, existing map[int64]query.PolicyDecision, cause string, at time.Time) (policy.DecisionChange, bool) {
	c := policy.DecisionChange{PURL: v.PURL, To: v.Outcome.State, Cause: cause, At: at}
	if old, ok := existing[v.VersionID]; ok {
		c.From = old.State
	}
	if c.From == c.To || (c.From == "" && c.To == rules.Allowed) {
		return policy.DecisionChange{}, false
	}
	for _, m := range v.Outcome.Matches {
		if m.Mode == rules.ModeEnforce && m.Satisfied == "" && m.Error == "" {
			c.Rules = append(c.Rules, m.Rule)
		}
	}
	return c, true
}

// sameMatches compares stored matches with new ones by value, since jsonb
// does not keep the bytes as written.
func sameMatches(stored []byte, matches []rules.Match) bool {
	var old []rules.Match
	if json.Unmarshal(stored, &old) != nil || len(old) != len(matches) {
		return false
	}
	for i := range old {
		a, b := old[i], matches[i]
		if a.Rule != b.Rule || a.Mode != b.Mode || a.Effect != b.Effect || a.Error != b.Error || a.Satisfied != b.Satisfied ||
			a.Rejected != b.Rejected || !slices.Equal(a.Evidence, b.Evidence) {
			return false
		}
	}
	return true
}

// Decision implements policy.Service.
func (s *Store) Decision(ctx context.Context, id string) (policy.Decision, []policy.DecisionEvent, error) {
	u, err := postgres.UUID(strings.TrimPrefix(id, policy.DecisionPrefix))
	if !strings.HasPrefix(id, policy.DecisionPrefix) || err != nil {
		return policy.Decision{}, nil, fmt.Errorf("%w: no decision %s (decision IDs look like %s01J…)", policy.ErrNotFound, id, policy.DecisionPrefix)
	}
	q := query.New(s.pool)
	row, err := q.Decision(ctx, u)
	return s.withEvents(ctx, q, row, err, id)
}

// DecisionFor implements policy.Service.
func (s *Store) DecisionFor(ctx context.Context, purl string) (policy.Decision, []policy.DecisionEvent, error) {
	q := query.New(s.pool)
	row, err := q.DecisionByPurl(ctx, purl)
	return s.withEvents(ctx, q, row, err, purl)
}

// DecisionsByVersions implements policy.Service.
func (s *Store) DecisionsByVersions(ctx context.Context, versionIDs []int64) (map[int64]policy.Decision, error) {
	rows, err := query.New(s.pool).DecisionsByVersions(ctx, versionIDs)
	if err != nil {
		return nil, fmt.Errorf("read decisions: %w", err)
	}
	out := make(map[int64]policy.Decision, len(rows))
	for _, row := range rows {
		d := policy.Decision{
			ID: policy.DecisionPrefix + postgres.ULID(row.ID), VersionID: row.VersionID, PURL: row.Purl,
			State: row.State, Shadow: row.ShadowState, CreatedAt: row.CreatedAt.Time.UTC(), UpdatedAt: row.UpdatedAt.Time.UTC(),
		}
		if err := json.Unmarshal(row.Matches, &d.Matches); err != nil {
			return nil, fmt.Errorf("read decision on %s: %w", row.Purl, err)
		}
		out[row.VersionID] = d
	}
	return out, nil
}

func (s *Store) withEvents(ctx context.Context, q *query.Queries, row query.PolicyDecision, err error, what string) (policy.Decision, []policy.DecisionEvent, error) {
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return policy.Decision{}, nil, fmt.Errorf("%w: no decision on %s", policy.ErrNotFound, what)
	case err != nil:
		return policy.Decision{}, nil, fmt.Errorf("read decision %s: %w", what, err)
	}
	d := policy.Decision{
		ID: policy.DecisionPrefix + postgres.ULID(row.ID), VersionID: row.VersionID, PURL: row.Purl,
		State: row.State, Shadow: row.ShadowState, CreatedAt: row.CreatedAt.Time.UTC(), UpdatedAt: row.UpdatedAt.Time.UTC(),
	}
	if err := json.Unmarshal(row.Matches, &d.Matches); err != nil {
		return policy.Decision{}, nil, fmt.Errorf("read decision %s: %w", what, err)
	}
	rows, err := q.DecisionEvents(ctx, row.ID)
	if err != nil {
		return policy.Decision{}, nil, fmt.Errorf("read decision %s history: %w", what, err)
	}
	events := make([]policy.DecisionEvent, 0, len(rows))
	for _, r := range rows {
		e := policy.DecisionEvent{
			Seq: r.Seq, FromState: r.FromState.String, ToState: r.ToState, FromShadow: r.FromShadow.String,
			ToShadow: r.ToShadow, Cause: r.Cause, At: r.At.Time.UTC(),
		}
		if err := json.Unmarshal(r.Matches, &e.Matches); err != nil {
			return policy.Decision{}, nil, fmt.Errorf("read decision %s history: %w", what, err)
		}
		events = append(events, e)
	}
	return d, events, nil
}
