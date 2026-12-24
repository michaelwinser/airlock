package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
)

var _ policy.Scans = (*Store)(nil)

// OnScanVerdict sets what runs, in the transaction that records them,
// with the verdicts recorded for the first time: the scan.verdict
// webhooks.
func (s *Store) OnScanVerdict(f func(ctx context.Context, tx pgx.Tx, vs []policy.ScanVerdict) error) {
	s.scanned = f
}

// RecordScanVerdicts implements policy.Scans.
func (s *Store) RecordScanVerdicts(ctx context.Context, vs []policy.ScanVerdict) (int, int, error) {
	var recorded []policy.ScanVerdict
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		for _, v := range vs {
			params, err := verdictParams(v)
			if err != nil {
				return err
			}
			n, err := q.InsertScanVerdict(ctx, params)
			if err != nil {
				return fmt.Errorf("record scan verdict: %w", err)
			}
			if n > 0 {
				recorded = append(recorded, v)
			}
		}
		if s.scanned == nil || len(recorded) == 0 {
			return nil
		}
		return s.scanned(ctx, tx, recorded)
	})
	if err != nil {
		return 0, 0, err //nolint:wrapcheck // Says what failed.
	}
	return len(recorded), len(vs) - len(recorded), nil
}

func verdictParams(v policy.ScanVerdict) (query.InsertScanVerdictParams, error) {
	id, err := postgres.UUID(v.ID)
	if err != nil {
		return query.InsertScanVerdictParams{}, fmt.Errorf("scan verdict %s: %w", v.ID, err)
	}
	edge, err := postgres.UUID(v.EdgeID)
	if err != nil {
		return query.InsertScanVerdictParams{}, fmt.Errorf("scan verdict %s: edge: %w", v.ID, err)
	}
	findings, err := json.Marshal(findingsOrEmpty(v.Findings))
	if err != nil {
		return query.InsertScanVerdictParams{}, fmt.Errorf("scan verdict %s: %w", v.ID, err)
	}
	return query.InsertScanVerdictParams{
		ID: id, Purl: v.PURL, Scanner: v.Scanner, Outcome: v.Outcome, Reason: v.Reason, Findings: findings,
		Filename: v.Filename, EdgeID: edge, At: ts(v.At),
	}, nil
}

// ScanVerdicts implements policy.Scans.
func (s *Store) ScanVerdicts(ctx context.Context, purl string) ([]policy.ScanVerdict, error) {
	rows, err := query.New(s.pool).ScanVerdictsOf(ctx, purl)
	if err != nil {
		return nil, fmt.Errorf("read scan verdicts of %s: %w", purl, err)
	}
	out := make([]policy.ScanVerdict, len(rows))
	for i, r := range rows {
		out[i] = policy.ScanVerdict{
			ID: postgres.ULID(r.ID), PURL: r.Purl, Scanner: r.Scanner, Outcome: r.Outcome, Reason: r.Reason,
			Filename: r.Filename, EdgeID: postgres.ULID(r.EdgeID), At: r.At.Time.UTC(),
		}
		if err := json.Unmarshal(r.Findings, &out[i].Findings); err != nil {
			return nil, fmt.Errorf("read scan verdict of %s: %w", purl, err)
		}
	}
	return out, nil
}

func findingsOrEmpty(fs []policy.ScanFinding) []policy.ScanFinding {
	if fs == nil {
		return []policy.ScanFinding{}
	}
	return fs
}
