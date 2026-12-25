package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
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
		return s.afterScans(ctx, tx, recorded)
	})
	if err != nil {
		return 0, 0, err //nolint:wrapcheck // Says what failed.
	}
	return len(recorded), len(vs) - len(recorded), nil
}

// CauseScan is the cause decision events record when a scan verdict
// decides a version again.
const CauseScan = "scan verdict" // as decide.CauseScan

// afterScans has the versions newly recorded verdicts are of decided
// again, for the scan requirement, and sends their webhooks.
func (s *Store) afterScans(ctx context.Context, tx pgx.Tx, recorded []policy.ScanVerdict) error {
	if len(recorded) == 0 {
		return nil
	}
	if s.redecide != nil {
		var ids []int64
		for _, purl := range distinctPURLs(recorded) {
			of, err := query.New(tx).DecidedVersionsOf(ctx, purl)
			if err != nil {
				return fmt.Errorf("versions scanned: %w", err)
			}
			ids = append(ids, of...)
		}
		if err := s.redecide(ctx, tx, ids, CauseScan); err != nil {
			return err
		}
	}
	if s.scanned == nil {
		return nil
	}
	return s.scanned(ctx, tx, recorded)
}

func distinctPURLs(vs []policy.ScanVerdict) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.PURL)
	}
	slices.Sort(out)
	return slices.Compact(out)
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

// LatestScans returns each scanner's latest verdict on each version, by
// versioned package URL and scanner, for the scan requirement.
func (s *Store) LatestScans(ctx context.Context, purls []string) (map[string]map[string]rules.Scanned, error) {
	rows, err := query.New(s.pool).LatestScans(ctx, purls)
	if err != nil {
		return nil, fmt.Errorf("latest scans: %w", err)
	}
	out := map[string]map[string]rules.Scanned{}
	for _, r := range rows {
		if out[r.Purl] == nil {
			out[r.Purl] = map[string]rules.Scanned{}
		}
		out[r.Purl][r.Scanner] = rules.Scanned{Outcome: r.Outcome, At: r.At.Time}
	}
	return out, nil
}

// putRescans makes each verdict's rescans its version's requests, in the
// caller's transaction: it ends the others and adds new ones.
func putRescans(ctx context.Context, q *query.Queries, verdicts []policy.Verdict, now pgtype.Timestamptz) error {
	ids := make([]int64, 0, len(verdicts))
	keep := []string{}
	for _, v := range verdicts {
		ids = append(ids, v.VersionID)
		for _, r := range v.Rescans {
			keep = append(keep, strconv.FormatInt(v.VersionID, 10)+" "+r.Scanner)
		}
	}
	if err := q.EndScanRequests(ctx, query.EndScanRequestsParams{VersionIds: ids, Keep: keep}); err != nil {
		return fmt.Errorf("end scan requests: %w", err)
	}
	for _, v := range verdicts {
		for _, r := range v.Rescans {
			if err := q.PutScanRequest(ctx, query.PutScanRequestParams{
				VersionID: v.VersionID, Purl: v.PURL, Scanner: r.Scanner, Rule: r.Rule, Filename: r.Filename, Path: r.Path, RequestedAt: now,
			}); err != nil {
				return fmt.Errorf("request scan of %s: %w", v.PURL, err)
			}
		}
	}
	return nil
}

// scanRequests is what the snapshot asks edges to scan; nil for nothing,
// so a snapshot without rescans is as before M7.
func scanRequests(ctx context.Context, q *query.Queries) (*snapshot.Scans, error) {
	rows, err := q.ScanRequests(ctx, policy.MaxRescans)
	if err != nil {
		return nil, fmt.Errorf("scan requests: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil //nolint:nilnil // No rescans is no part.
	}
	out := &snapshot.Scans{Requested: make([]snapshot.ScanRequest, len(rows))}
	for i, r := range rows {
		out.Requested[i] = snapshot.ScanRequest{PURL: r.Purl, Scanner: r.Scanner, Filename: r.Filename, Path: r.Path, Since: r.RequestedAt.Time.UTC()}
	}
	return out, nil
}

// rescansOf is a version's scan requests, for why.
func rescansOf(ctx context.Context, q *query.Queries, purl string) ([]policy.Rescan, error) {
	rows, err := q.ScanRequestsOf(ctx, purl)
	if err != nil {
		return nil, fmt.Errorf("scan requests of %s: %w", purl, err)
	}
	out := make([]policy.Rescan, len(rows))
	for i, r := range rows {
		out[i] = policy.Rescan{Scanner: r.Scanner, Rule: r.Rule, RequestedAt: r.RequestedAt.Time.UTC()}
	}
	return out, nil
}
