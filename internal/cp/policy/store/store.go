// Package store implements policy.Service on PostgreSQL, in the policy
// schema (migrations 0008 and 0013).
package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// Store implements policy.Service.
type Store struct {
	pool     *pgxpool.Pool
	clk      clock.Clock
	identity identity.Service
	ids      id.Generator
	key      ed25519.PrivateKey
	changed  func(ctx context.Context, tx pgx.Tx) error

	redecide        func(ctx context.Context, tx pgx.Tx, versionIDs []int64, cause string) error
	approvalChanged func(ctx context.Context, tx pgx.Tx, changes []policy.ApprovalChange) error
	waiverChanged   func(ctx context.Context, tx pgx.Tx, changes []policy.WaiverChange) error
	waiverDue       func(ctx context.Context, tx pgx.Tx, at time.Time) error
	decisionChanged func(ctx context.Context, tx pgx.Tx, changes []policy.DecisionChange) error
	scanned         func(ctx context.Context, tx pgx.Tx, vs []policy.ScanVerdict) error
}

// OnDecisionChange sets what runs in the transaction that changes
// decisions' states: telling webhooks (decision.changed).
func (s *Store) OnDecisionChange(f func(ctx context.Context, tx pgx.Tx, changes []policy.DecisionChange) error) {
	s.decisionChanged = f
}

// OnChange sets what runs in the transaction of every policy apply or
// delete that changes what is in force: deciding every version again.
func (s *Store) OnChange(f func(ctx context.Context, tx pgx.Tx) error) { s.changed = f }

func (s *Store) policyChanged(ctx context.Context, tx pgx.Tx) error {
	if s.changed == nil {
		return nil
	}
	return s.changed(ctx, tx)
}

var _ policy.Service = (*Store)(nil)

// New returns a Store that signs snapshots with key.
func New(pool *pgxpool.Pool, clk clock.Clock, idents identity.Service, ids id.Generator, key ed25519.PrivateKey) *Store {
	return &Store{pool: pool, clk: clk, identity: idents, ids: ids, key: key}
}

// Snapshot implements policy.Service. Edges poll it, so the common case,
// nothing changed, takes no lock: it compiles, compares digests and
// returns the stored envelope. A new revision is signed in both forms.
func (s *Store) Snapshot(ctx context.Context, schema string) (policy.Signed, error) {
	content, digest, seq, err := s.compile(ctx)
	if err != nil {
		return policy.Signed{}, err
	}
	latest, err := query.New(s.pool).LatestSnapshot(ctx)
	switch {
	case err == nil && bytes.Equal(latest.Digest, digest) && s.signedByUs(latest.Envelope):
		return served(latest, schema), nil
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return policy.Signed{}, fmt.Errorf("read snapshot: %w", err)
	}
	var out policy.Signed
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		if err := q.LockSnapshots(ctx); err != nil {
			return fmt.Errorf("lock snapshots: %w", err)
		}
		latest, err := q.LatestSnapshot(ctx)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read snapshot: %w", err)
		}
		if err == nil && bytes.Equal(latest.Digest, digest) && s.signedByUs(latest.Envelope) { // Another replica issued it.
			out = served(latest, schema)
			return nil
		}
		now := s.clk.Now().UTC()
		content.Revision, content.IssuedAt = latest.Revision+1, now
		env, err := snapshot.Sign(content, s.key)
		if err != nil {
			return err //nolint:wrapcheck // Wrapped by snapshot.
		}
		v1, err := snapshot.Sign(content.V1(), s.key)
		if err != nil {
			return err //nolint:wrapcheck // Wrapped by snapshot.
		}
		row := query.PolicySnapshot{
			Revision: content.Revision, IssuedAt: pgtype.Timestamptz{Time: now, Valid: true}, Digest: digest,
			Envelope: env, EnvelopeV1: v1, DecisionSeq: pgtype.Int8{Int64: seq, Valid: true},
		}
		if err := q.InsertSnapshot(ctx, query.InsertSnapshotParams(row)); err != nil {
			return fmt.Errorf("record snapshot: %w", err)
		}
		out = served(row, schema)
		return nil
	})
	if err != nil {
		return policy.Signed{}, err //nolint:wrapcheck // Wrapped above.
	}
	return out, nil
}

// served is a stored revision in the form asked for: v2, or v1 for edges
// from before M4. Revisions issued before M4 have only their v1 envelope.
func served(r query.PolicySnapshot, schema string) policy.Signed {
	out := policy.Signed{Revision: r.Revision, Envelope: r.Envelope, Schema: snapshot.SchemaV2}
	switch {
	case !r.DecisionSeq.Valid && r.EnvelopeV1 == nil: // Issued before M4: v1 only.
		out.Schema = snapshot.SchemaV1
	case schema != snapshot.SchemaV2:
		out.Envelope, out.Schema = r.EnvelopeV1, snapshot.SchemaV1
	}
	return out
}

// compile gathers what the snapshot carries, its digest (the SHA-256 of
// the content without revision and time), and the last decision event it
// reflects, read first so it never claims more than the content holds.
func (s *Store) compile(ctx context.Context) (snapshot.Snapshot, []byte, int64, error) {
	q := query.New(s.pool)
	seq, err := q.LastDecisionSeq(ctx)
	if err != nil {
		return snapshot.Snapshot{}, nil, 0, fmt.Errorf("compile snapshot: %w", err)
	}
	settings, err := s.identity.Settings(ctx)
	if err != nil {
		return snapshot.Snapshot{}, nil, 0, fmt.Errorf("compile snapshot: %w", err)
	}
	paths, err := s.identity.RegisteredPaths(ctx)
	if err != nil {
		return snapshot.Snapshot{}, nil, 0, fmt.Errorf("compile snapshot: %w", err)
	}
	content := snapshot.Snapshot{
		Schema: snapshot.SchemaV2,
		Identity: snapshot.Identity{
			Mode: snapshot.ModeAsserted, RequireRegisteredProject: settings.RequireRegisteredProject, RegisteredProjects: paths,
		},
	}
	if err := s.compilePolicy(ctx, q, &content); err != nil {
		return snapshot.Snapshot{}, nil, 0, err
	}
	b, err := json.Marshal(content)
	if err != nil {
		return snapshot.Snapshot{}, nil, 0, fmt.Errorf("compile snapshot: %w", err)
	}
	sum := sha256.Sum256(b)
	return content, sum[:], seq, nil
}

// compilePolicy adds v2's parts: the policy in force, denied and pending
// decisions, and
// the advisory index's digest.
func (s *Store) compilePolicy(ctx context.Context, q *query.Queries, content *snapshot.Snapshot) error {
	ps, err := s.Policies(ctx)
	if err != nil {
		return fmt.Errorf("compile snapshot: %w", err)
	}
	if content.Policy, content.Cooldown, err = policy.Compiled(ps); err != nil {
		return fmt.Errorf("compile snapshot: %w", err)
	}
	rows, err := q.RefusedDecisions(ctx)
	if err != nil {
		return fmt.Errorf("compile snapshot: refused decisions: %w", err)
	}
	content.Decisions = &snapshot.Decisions{Denied: make([]snapshot.Denied, 0, len(rows))}
	for _, r := range rows {
		d := policy.Decision{ID: policy.DecisionPrefix + postgres.ULID(r.ID), PURL: r.Purl, State: r.State}
		if err := json.Unmarshal(r.Matches, &d.Matches); err != nil {
			return fmt.Errorf("compile snapshot: decision on %s: %w", r.Purl, err)
		}
		content.Decisions.Denied = append(content.Decisions.Denied, snapshot.Denied{PURL: d.PURL, ID: d.ID, State: d.State, Reason: policy.DenialReason(d)})
	}
	policy.SortDenied(content.Decisions.Denied) // Byte order, whatever the database's collation.
	if content.Exemptions, err = s.exemptions(ctx, q); err != nil {
		return fmt.Errorf("compile snapshot: %w", err)
	}
	if content.Scans, err = scanRequests(ctx, q); err != nil {
		return fmt.Errorf("compile snapshot: %w", err)
	}
	part, err := q.LatestPart(ctx, partAdvisories)
	switch {
	case err == nil:
		content.Advisories = &snapshot.PartRef{Digest: part.Digest, Size: part.Size}
	case !errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("compile snapshot: advisory index: %w", err)
	}
	return nil
}

// exemptions is the approved versions and the waivers in force, one
// entry per package URL, sorted.
func (s *Store) exemptions(ctx context.Context, q *query.Queries) ([]snapshot.Exemption, error) {
	ok, err := approved(ctx, q)
	if err != nil {
		return nil, err
	}
	byPURL := map[string]*snapshot.Exemption{}
	entry := func(purl string) *snapshot.Exemption {
		if e, found := byPURL[purl]; found {
			return e
		}
		e := &snapshot.Exemption{PURL: purl}
		byPURL[purl] = e
		return e
	}
	for _, a := range ok {
		e := entry(a.PURL)
		e.Approved, e.Reason = true, a.Reason
	}
	ws, err := q.ActiveWaivers(ctx, ts(s.clk.Now().UTC()))
	if err != nil {
		return nil, fmt.Errorf("read waivers: %w", err)
	}
	for _, w := range ws {
		e := entry(w.Purl)
		e.Waived = append(e.Waived, w.Rules...)
		if e.Reason == "" {
			e.Reason = "waiver " + policy.WaiverPrefix + postgres.ULID(w.ID)
		}
	}
	out := make([]snapshot.Exemption, 0, len(byPURL))
	for _, e := range byPURL {
		slices.Sort(e.Waived)
		e.Waived = slices.Compact(e.Waived)
		out = append(out, *e)
	}
	snapshot.SortExemptions(out)
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// signedByUs reports whether a stored envelope carries the current key's
// signature. After a key rotation the next poll issues a new revision
// signed with the new key, rather than serving one edges would refuse.
func (s *Store) signedByUs(envelope []byte) bool {
	pub, _ := s.key.Public().(ed25519.PublicKey)
	_, err := snapshot.Open(envelope, pub)
	return err == nil
}
