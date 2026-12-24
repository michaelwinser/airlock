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

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store/query"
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
// returns the stored envelope.
func (s *Store) Snapshot(ctx context.Context) (policy.Signed, error) {
	content, digest, err := s.compile(ctx)
	if err != nil {
		return policy.Signed{}, err
	}
	latest, err := query.New(s.pool).LatestSnapshot(ctx)
	switch {
	case err == nil && bytes.Equal(latest.Digest, digest) && s.signedByUs(latest.Envelope):
		return policy.Signed{Revision: latest.Revision, Envelope: latest.Envelope}, nil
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
			out = policy.Signed{Revision: latest.Revision, Envelope: latest.Envelope}
			return nil
		}
		now := s.clk.Now().UTC()
		content.Revision, content.IssuedAt = latest.Revision+1, now
		env, err := snapshot.Sign(content, s.key)
		if err != nil {
			return err //nolint:wrapcheck // Wrapped by snapshot.
		}
		if err := q.InsertSnapshot(ctx, query.InsertSnapshotParams{
			Revision: content.Revision, IssuedAt: pgtype.Timestamptz{Time: now, Valid: true}, Digest: digest, Envelope: env,
		}); err != nil {
			return fmt.Errorf("record snapshot: %w", err)
		}
		out = policy.Signed{Revision: content.Revision, Envelope: env}
		return nil
	})
	if err != nil {
		return policy.Signed{}, err //nolint:wrapcheck // Wrapped above.
	}
	return out, nil
}

// compile gathers what the snapshot carries, and its digest: the SHA-256
// of the content without revision and time.
func (s *Store) compile(ctx context.Context) (snapshot.Snapshot, []byte, error) {
	settings, err := s.identity.Settings(ctx)
	if err != nil {
		return snapshot.Snapshot{}, nil, fmt.Errorf("compile snapshot: %w", err)
	}
	paths, err := s.identity.RegisteredPaths(ctx)
	if err != nil {
		return snapshot.Snapshot{}, nil, fmt.Errorf("compile snapshot: %w", err)
	}
	content := snapshot.Snapshot{
		Schema: snapshot.Schema,
		Identity: snapshot.Identity{
			Mode: snapshot.ModeAsserted, RequireRegisteredProject: settings.RequireRegisteredProject, RegisteredProjects: paths,
		},
	}
	b, err := json.Marshal(content)
	if err != nil {
		return snapshot.Snapshot{}, nil, fmt.Errorf("compile snapshot: %w", err)
	}
	sum := sha256.Sum256(b)
	return content, sum[:], nil
}

// signedByUs reports whether a stored envelope carries the current key's
// signature. After a key rotation the next poll issues a new revision
// signed with the new key, rather than serving one edges would refuse.
func (s *Store) signedByUs(envelope []byte) bool {
	pub, _ := s.key.Public().(ed25519.PublicKey)
	_, err := snapshot.Open(envelope, pub)
	return err == nil
}
