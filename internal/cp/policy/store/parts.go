package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store/query"
)

const (
	partAdvisories = "advisories"
	keepParts      = 3 // per kind: edges a revision or two behind still find theirs
)

// PutAdvisoryIndex stores the advisory index's JSON as the latest part of
// its kind, unless it is already the latest, and drops all but the newest
// few. It returns the part's digest and whether it was new.
func (s *Store) PutAdvisoryIndex(ctx context.Context, body []byte) (string, bool, error) {
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	q := query.New(s.pool)
	latest, err := q.LatestPart(ctx, partAdvisories)
	switch {
	case err == nil && latest.Digest == digest:
		return digest, false, nil
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return "", false, fmt.Errorf("read advisory index: %w", err)
	}
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	if _, err := w.Write(body); err != nil {
		return "", false, fmt.Errorf("compress advisory index: %w", err)
	}
	if err := w.Close(); err != nil {
		return "", false, fmt.Errorf("compress advisory index: %w", err)
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		if err := q.InsertPart(ctx, query.InsertPartParams{
			Digest: digest, Kind: partAdvisories, Size: int64(len(body)), Gz: gz.Bytes(),
			CreatedAt: pgtype.Timestamptz{Time: s.clk.Now().UTC(), Valid: true},
		}); err != nil {
			return fmt.Errorf("store advisory index: %w", err)
		}
		if err := q.PruneParts(ctx, query.PrunePartsParams{Kind: partAdvisories, Keep: keepParts}); err != nil {
			return fmt.Errorf("prune advisory indexes: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", false, err //nolint:wrapcheck // Wrapped inside.
	}
	return digest, true, nil
}

// Part implements policy.Service.
func (s *Store) Part(ctx context.Context, digest string) ([]byte, error) {
	gz, err := query.New(s.pool).Part(ctx, digest)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, fmt.Errorf("%w: no snapshot part %s (it may be older than the last %d)", policy.ErrNotFound, digest, keepParts)
	case err != nil:
		return nil, fmt.Errorf("read snapshot part %s: %w", digest, err)
	}
	return gz, nil
}
