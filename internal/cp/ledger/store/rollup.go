package store

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/ledger/store/query"
)

type dailyKey struct {
	day     time.Time
	project pgtype.UUID
	version int64
}

type summaryKey struct {
	project pgtype.UUID
	version int64
}

type summary struct {
	first, last time.Time
	newBuilds   int64
	lastBuild   pgtype.UUID
	lastBuildAt time.Time
}

type manifest struct {
	project     pgtype.UUID
	versions    map[int64]bool
	first, last time.Time
}

// rollUp updates the compact tiers from newly recorded events: daily
// counts, build manifests, then the usage summary, whose build counts
// come from the versions each manifest gained.
func rollUp(ctx context.Context, q *query.Queries, fresh []row) error {
	daily := map[dailyKey][2]int64{}
	sums := map[summaryKey]*summary{}
	builds := map[pgtype.UUID]*manifest{}
	for _, r := range fresh {
		if !counts(r.Event) || !r.project.Valid || r.versionID == 0 {
			continue
		}
		dk := dailyKey{time.Date(r.At.Year(), r.At.Month(), r.At.Day(), 0, 0, 0, 0, time.UTC), r.project, r.versionID}
		d := daily[dk]
		daily[dk] = [2]int64{d[0] + 1, d[1] + r.Bytes}

		sk := summaryKey{r.project, r.versionID}
		sum := sums[sk]
		if sum == nil {
			sum = &summary{first: r.At, last: r.At}
			sums[sk] = sum
		}
		sum.first, sum.last = minTime(sum.first, r.At), maxTime(sum.last, r.At)
		if !r.build.Valid {
			continue
		}
		if !r.At.Before(sum.lastBuildAt) {
			sum.lastBuild, sum.lastBuildAt = r.build, r.At
		}
		m := builds[r.build]
		if m == nil {
			m = &manifest{project: r.project, versions: map[int64]bool{}, first: r.At, last: r.At}
			builds[r.build] = m
		}
		m.versions[r.versionID] = true
		m.first, m.last = minTime(m.first, r.At), maxTime(m.last, r.At)
	}
	if err := addDaily(ctx, q, daily); err != nil {
		return err
	}
	if err := mergeManifests(ctx, q, builds, sums); err != nil {
		return err
	}
	return addSummary(ctx, q, sums)
}

func addDaily(ctx context.Context, q *query.Queries, daily map[dailyKey][2]int64) error {
	if len(daily) == 0 {
		return nil
	}
	var p query.AddDailyParams
	for _, k := range sortedKeys(daily, func(a, b dailyKey) int {
		return cmp.Or(a.day.Compare(b.day), compareUUID(a.project, b.project), cmp.Compare(a.version, b.version))
	}) {
		p.Days = append(p.Days, pgtype.Date{Time: k.day, Valid: true})
		p.ProjectIds = append(p.ProjectIds, k.project)
		p.VersionIds = append(p.VersionIds, k.version)
		p.Counts = append(p.Counts, daily[k][0])
		p.ByteCounts = append(p.ByteCounts, daily[k][1])
	}
	if err := q.AddDaily(ctx, p); err != nil {
		return fmt.Errorf("add daily usage: %w", err)
	}
	return nil
}

// mergeManifests adds each build's versions to its manifest, under a row
// lock, and counts a new build in the summary for each version that the
// manifest did not have.
func mergeManifests(ctx context.Context, q *query.Queries, builds map[pgtype.UUID]*manifest, sums map[summaryKey]*summary) error {
	if len(builds) == 0 {
		return nil
	}
	ids := sortedKeys(builds, compareUUID)
	ensure := query.EnsureManifestsParams{BuildIds: ids}
	for _, id := range ids {
		ensure.ProjectIds = append(ensure.ProjectIds, builds[id].project)
		ensure.Ats = append(ensure.Ats, ts(builds[id].first))
	}
	if err := q.EnsureManifests(ctx, ensure); err != nil {
		return fmt.Errorf("create build manifests: %w", err)
	}
	locked, err := q.LockManifests(ctx, ids)
	if err != nil {
		return fmt.Errorf("lock build manifests: %w", err)
	}
	updates := make([]query.UpdateManifestParams, 0, len(locked))
	for _, l := range locked {
		m := builds[l.BuildID]
		merged := slices.Clone(l.VersionIds)
		for v := range m.versions {
			if _, found := slices.BinarySearch(l.VersionIds, v); !found {
				merged = append(merged, v)
				sums[summaryKey{m.project, v}].newBuilds++
			}
		}
		slices.Sort(merged)
		updates = append(updates, query.UpdateManifestParams{VersionIds: merged, FirstAt: ts(m.first), LastAt: ts(m.last), BuildID: l.BuildID})
	}
	var firstErr error
	res := q.UpdateManifest(ctx, updates)
	res.Exec(func(_ int, err error) { firstErr = cmp.Or(firstErr, err) })
	if err := cmp.Or(firstErr, res.Close()); err != nil {
		return fmt.Errorf("update build manifests: %w", err)
	}
	return nil
}

func addSummary(ctx context.Context, q *query.Queries, sums map[summaryKey]*summary) error {
	if len(sums) == 0 {
		return nil
	}
	var p query.AddSummaryParams
	for _, k := range sortedKeys(sums, func(a, b summaryKey) int {
		return cmp.Or(compareUUID(a.project, b.project), cmp.Compare(a.version, b.version))
	}) {
		s := sums[k]
		p.ProjectIds = append(p.ProjectIds, k.project)
		p.VersionIds = append(p.VersionIds, k.version)
		p.Firsts = append(p.Firsts, ts(s.first))
		p.Lasts = append(p.Lasts, ts(s.last))
		p.NewBuilds = append(p.NewBuilds, s.newBuilds)
		p.LastBuildIds = append(p.LastBuildIds, s.lastBuild)
	}
	if err := q.AddSummary(ctx, p); err != nil {
		return fmt.Errorf("add usage summary: %w", err)
	}
	return nil
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
