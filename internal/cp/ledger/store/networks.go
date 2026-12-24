package store

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
)

type networkKey struct {
	project pgtype.UUID
	network netip.Prefix
}

// sighting is the events of one project from one network in a batch.
type sighting struct {
	networkKey
	first, last time.Time
	firstRow    *row // the earliest event, which an anomaly names
}

// flagNetworks records the networks each project was seen from in fresh
// and flags a project's new network as an anomaly, unless it is the
// project's first. It returns how many it flagged. Every event with a
// project and a source IP counts, metadata requests and failures included:
// the question is where the identity was used from.
func flagNetworks(ctx context.Context, q *query.Queries, now time.Time, fresh []row) (int, error) {
	seen := sightings(fresh)
	if len(seen) == 0 {
		return 0, nil
	}
	var projects []pgtype.UUID
	for _, s := range seen {
		if len(projects) == 0 || projects[len(projects)-1] != s.project {
			projects = append(projects, s.project)
		}
	}
	if err := q.LockProjects(ctx, projects); err != nil {
		return 0, fmt.Errorf("lock projects for network checks: %w", err)
	}
	known, err := q.KnownProjects(ctx, projects)
	if err != nil {
		return 0, fmt.Errorf("read known projects: %w", err)
	}
	baselined := map[pgtype.UUID]bool{}
	for _, p := range known {
		baselined[p] = true
	}
	var up query.UpsertNetworksParams
	for _, s := range seen {
		up.ProjectIds = append(up.ProjectIds, s.project)
		up.Networks = append(up.Networks, s.network)
		up.Firsts = append(up.Firsts, ts(s.first))
		up.Lasts = append(up.Lasts, ts(s.last))
	}
	upserted, err := q.UpsertNetworks(ctx, up)
	if err != nil {
		return 0, fmt.Errorf("record networks: %w", err)
	}
	isNew := map[networkKey]bool{}
	for _, u := range upserted {
		isNew[networkKey{u.ProjectID, u.Network}] = u.Inserted
	}
	an := query.InsertAnomaliesParams{DetectedAt: ts(now)}
	for _, s := range newSightings(seen, isNew, baselined) {
		r := s.firstRow
		an.Ids = append(an.Ids, r.uid)
		an.ProjectIds = append(an.ProjectIds, s.project)
		an.Networks = append(an.Networks, s.network)
		an.Identities = append(an.Identities, r.Identity)
		an.SourceIps = append(an.SourceIps, r.SourceIP)
		an.Ats = append(an.Ats, ts(r.At))
	}
	if len(an.Ids) == 0 {
		return 0, nil
	}
	if err := q.InsertAnomalies(ctx, an); err != nil {
		return 0, fmt.Errorf("record anomalies: %w", err)
	}
	return len(an.Ids), nil
}

// sightings groups fresh by project and network, sorted by project, then
// by first sighting.
func sightings(fresh []row) []sighting {
	by := map[networkKey]*sighting{}
	for i := range fresh {
		r := &fresh[i]
		if !r.project.Valid || !r.SourceIP.IsValid() {
			continue
		}
		k := networkKey{r.project, ledger.Network(r.SourceIP)}
		s := by[k]
		if s == nil {
			s = &sighting{networkKey: k, first: r.At, last: r.At, firstRow: r}
			by[k] = s
		}
		if r.At.Before(s.first) {
			s.first, s.firstRow = r.At, r
		}
		s.last = maxTime(s.last, r.At)
	}
	out := make([]sighting, 0, len(by))
	for _, s := range by {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b sighting) int {
		return cmp.Or(
			slices.Compare(a.project.Bytes[:], b.project.Bytes[:]),
			a.first.Compare(b.first),
			a.network.Addr().Compare(b.network.Addr()),
		)
	})
	return out
}

// newSightings are the sightings to flag: networks new to their project,
// except a project's first, which is its baseline. seen is sorted by
// project, then first sighting, so a new project's earliest network
// comes first.
func newSightings(seen []sighting, isNew map[networkKey]bool, baselined map[pgtype.UUID]bool) []sighting {
	var out []sighting
	for _, s := range seen {
		if !isNew[s.networkKey] {
			continue
		}
		if !baselined[s.project] {
			baselined[s.project] = true // This one is the baseline.
			continue
		}
		out = append(out, s)
	}
	return out
}

// Anomalies implements ledger.Service.
func (s *Store) Anomalies(ctx context.Context, projectID string, p ledger.Page) ([]ledger.Anomaly, string, error) {
	params := query.AnomaliesParams{FirstPage: true, MaxRows: fetch(p)}
	if p.Cursor != "" {
		f, err := decode(p.Cursor, 2)
		if err != nil {
			return nil, "", err
		}
		at, err := decodeTime(f[0])
		if err != nil {
			return nil, "", err
		}
		if params.AfterID, err = postgres.UUID(f[1]); err != nil {
			return nil, "", ledger.ErrBadCursor
		}
		params.FirstPage, params.AfterAt = false, ts(at)
	}
	if projectID != "" {
		pid, err := postgres.UUID(projectID)
		if err != nil {
			return nil, "", nil //nolint:nilerr // A malformed ID names no project: no anomalies.
		}
		params.AnyProject, params.ProjectID = true, pid
	}
	rows, err := query.New(s.pool).Anomalies(ctx, params)
	if err != nil {
		return nil, "", fmt.Errorf("read anomalies: %w", err)
	}
	more := len(rows) > int(limit(p))
	if more {
		rows = rows[:limit(p)]
	}
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = postgres.ULID(r.ProjectID)
	}
	projects, err := s.identity.ProjectsByIDs(ctx, ids)
	if err != nil {
		return nil, "", fmt.Errorf("read anomalies: %w", err)
	}
	out := make([]ledger.Anomaly, len(rows))
	for i, r := range rows {
		out[i] = ledger.Anomaly{
			ID: postgres.ULID(r.ID), Kind: r.Kind, ProjectID: ids[i], Project: projects[ids[i]].Path,
			Network: r.Network, SourceIP: r.SourceIp, Identity: r.Identity,
			At: r.At.Time.UTC(), DetectedAt: r.DetectedAt.Time.UTC(),
		}
	}
	next := ""
	if more {
		last := rows[len(rows)-1]
		next = encode(strconv.FormatInt(last.DetectedAt.Time.UnixNano(), 10), postgres.ULID(last.ID))
	}
	return out, next, nil
}
