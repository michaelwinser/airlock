package store

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
)

// maxPage caps a page, as identity.MaxPage does.
const maxPage = 500

func limit(p ledger.Page) int32 {
	if p.Limit <= 0 || p.Limit > maxPage {
		return maxPage
	}
	return int32(p.Limit)
}

// fetch is how many rows to ask for: one more than the page, to learn
// whether there is a next page.
func fetch(p ledger.Page) int32 { return limit(p) + 1 }

// usageKey is the keyset position of a usage_summary row.
type usageKey struct {
	seen    time.Time
	project pgtype.UUID
	version int64
}

// Cursors are base64url of "|"-separated fields: the last row's sort key.
func encode(fields ...string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Join(fields, "|")))
}

func decode(cursor string, n int) ([]string, error) {
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return nil, ledger.ErrBadCursor
	}
	f := strings.Split(string(b), "|")
	if len(f) != n {
		return nil, ledger.ErrBadCursor
	}
	return f, nil
}

func decodeTime(s string) (time.Time, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}, ledger.ErrBadCursor
	}
	return time.Unix(0, n).UTC(), nil
}

func decodeUsage(cursor string) (usageKey, bool, error) {
	if cursor == "" {
		return usageKey{}, true, nil
	}
	f, err := decode(cursor, 3)
	if err != nil {
		return usageKey{}, false, err
	}
	seen, err := decodeTime(f[0])
	if err != nil {
		return usageKey{}, false, err
	}
	project, err := postgres.UUID(f[1])
	if err != nil {
		return usageKey{}, false, ledger.ErrBadCursor
	}
	version, err := strconv.ParseInt(f[2], 10, 64)
	if err != nil {
		return usageKey{}, false, ledger.ErrBadCursor
	}
	return usageKey{seen, project, version}, false, nil
}

// PackageUsers implements ledger.Service.
func (s *Store) PackageUsers(ctx context.Context, pkg, version string, p ledger.Page) ([]ledger.Use, string, error) {
	after, first, err := decodeUsage(p.Cursor)
	if err != nil {
		return nil, "", err
	}
	versions, err := s.catalog.VersionsOf(ctx, pkg, version)
	if err != nil || len(versions) == 0 {
		return nil, "", err //nolint:wrapcheck // Already says what failed.
	}
	ids := make([]int64, len(versions))
	for i, v := range versions {
		ids[i] = v.ID
	}
	rows, err := query.New(s.pool).UsersOfVersions(ctx, query.UsersOfVersionsParams{
		VersionIds: ids, FirstPage: first, AfterSeen: ts(after.seen), AfterProject: after.project, AfterVersion: after.version,
		MaxRows: fetch(p),
	})
	if err != nil {
		return nil, "", fmt.Errorf("read package users: %w", err)
	}
	return s.uses(ctx, rows, versions, limit(p))
}

// ProjectUsage implements ledger.Service.
func (s *Store) ProjectUsage(ctx context.Context, projectID string, p ledger.Page) ([]ledger.Use, string, error) {
	after, first, err := decodeUsage(p.Cursor)
	if err != nil {
		return nil, "", err
	}
	pid, err := postgres.UUID(projectID)
	if err != nil {
		return nil, "", nil //nolint:nilerr // A malformed ID names no project: no usage.
	}
	rows, err := query.New(s.pool).UsageOfProject(ctx, query.UsageOfProjectParams{
		ProjectID: pid, FirstPage: first, AfterSeen: ts(after.seen), AfterProject: after.project, AfterVersion: after.version,
		MaxRows: fetch(p),
	})
	if err != nil {
		return nil, "", fmt.Errorf("read project usage: %w", err)
	}
	ids := make([]int64, len(rows))
	for i, r := range rows {
		ids[i] = r.VersionID
	}
	versions, err := s.catalog.Versions(ctx, ids)
	if err != nil {
		return nil, "", fmt.Errorf("read versions: %w", err)
	}
	return s.uses(ctx, rows, versions, limit(p))
}

// uses resolves summary rows' names and the next page's cursor. rows may
// hold one more than max: the next page exists.
func (s *Store) uses(ctx context.Context, rows []query.LedgerUsageSummary, versions []catalog.Version, max int32) ([]ledger.Use, string, error) {
	more := len(rows) > int(max)
	if more {
		rows = rows[:max]
	}
	byID := make(map[int64]catalog.VersionKey, len(versions))
	for _, v := range versions {
		byID[v.ID] = v.VersionKey
	}
	var projectIDs, buildIDs []string
	for _, r := range rows {
		projectIDs = append(projectIDs, postgres.ULID(r.ProjectID))
		if r.LastBuildID.Valid {
			buildIDs = append(buildIDs, postgres.ULID(r.LastBuildID))
		}
	}
	projects, err := s.identity.ProjectsByIDs(ctx, projectIDs)
	if err != nil {
		return nil, "", fmt.Errorf("read projects: %w", err)
	}
	builds, err := s.identity.BuildsByIDs(ctx, buildIDs)
	if err != nil {
		return nil, "", fmt.Errorf("read builds: %w", err)
	}
	out := make([]ledger.Use, 0, len(rows))
	for _, r := range rows {
		pid, v := postgres.ULID(r.ProjectID), byID[r.VersionID]
		u := ledger.Use{
			ProjectID: pid, Project: projects[pid].Path, VersionID: r.VersionID, Package: v.Package, Version: v.Version,
			FirstSeen: r.FirstSeen.Time.UTC(), LastSeen: r.LastSeen.Time.UTC(), Builds: r.BuildCount,
		}
		if r.LastBuildID.Valid {
			bid := postgres.ULID(r.LastBuildID)
			u.LastBuild = &ledger.BuildRef{ID: bid, Name: builds[bid].Name}
		}
		out = append(out, u)
	}
	next := ""
	if more {
		last := rows[len(rows)-1]
		next = encode(strconv.FormatInt(last.LastSeen.Time.UnixNano(), 10), postgres.ULID(last.ProjectID), strconv.FormatInt(last.VersionID, 10))
	}
	return out, next, nil
}

// Builds implements ledger.Service.
func (s *Store) Builds(ctx context.Context, projectID string, p ledger.Page) ([]ledger.BuildUsage, string, error) {
	first, afterAt, afterBuild := true, time.Time{}, pgtype.UUID{}
	if p.Cursor != "" {
		f, err := decode(p.Cursor, 2)
		if err != nil {
			return nil, "", err
		}
		if afterAt, err = decodeTime(f[0]); err != nil {
			return nil, "", err
		}
		if afterBuild, err = postgres.UUID(f[1]); err != nil {
			return nil, "", ledger.ErrBadCursor
		}
		first = false
	}
	pid, err := postgres.UUID(projectID)
	if err != nil {
		return nil, "", nil //nolint:nilerr // A malformed ID names no project: no builds.
	}
	rows, err := query.New(s.pool).BuildsOfProject(ctx, query.BuildsOfProjectParams{
		ProjectID: pid, FirstPage: first, AfterAt: ts(afterAt), AfterBuild: afterBuild, MaxRows: fetch(p),
	})
	if err != nil {
		return nil, "", fmt.Errorf("read builds: %w", err)
	}
	more := len(rows) > int(limit(p))
	if more {
		rows = rows[:limit(p)]
	}
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = postgres.ULID(r.BuildID)
	}
	builds, err := s.identity.BuildsByIDs(ctx, ids)
	if err != nil {
		return nil, "", fmt.Errorf("read builds: %w", err)
	}
	out := make([]ledger.BuildUsage, len(rows))
	for i, r := range rows {
		b := builds[ids[i]]
		out[i] = ledger.BuildUsage{
			BuildRef: ledger.BuildRef{ID: ids[i], Name: b.Name}, ProjectID: projectID, Project: b.Project,
			Versions: r.Versions, FirstAt: r.FirstAt.Time.UTC(), LastAt: r.LastAt.Time.UTC(),
		}
	}
	next := ""
	if more {
		last := rows[len(rows)-1]
		next = encode(strconv.FormatInt(last.LastAt.Time.UnixNano(), 10), postgres.ULID(last.BuildID))
	}
	return out, next, nil
}

// Build implements ledger.Service. A build that fetched no artifacts has
// no components.
func (s *Store) Build(ctx context.Context, buildID string) (ledger.BuildUsage, error) {
	out := ledger.BuildUsage{BuildRef: ledger.BuildRef{ID: buildID}}
	bid, err := postgres.UUID(buildID)
	if err != nil {
		return out, nil //nolint:nilerr // A malformed ID names no build: nothing fetched.
	}
	byID, err := s.observedComponents(ctx, bid, &out)
	if err != nil {
		return out, err
	}
	if err := s.declaredComponents(ctx, bid, &out, byID); err != nil {
		return out, err
	}
	out.Components = make([]ledger.Component, 0, len(byID))
	for _, c := range byID {
		out.Components = append(out.Components, *c)
	}
	sortComponents(out.Components)
	return out, nil
}

// observedComponents reads what a build fetched into out, returning its
// components by version ID.
func (s *Store) observedComponents(ctx context.Context, bid pgtype.UUID, out *ledger.BuildUsage) (map[int64]*ledger.Component, error) {
	byID := map[int64]*ledger.Component{}
	m, err := query.New(s.pool).Manifest(ctx, bid)
	if errors.Is(err, pgx.ErrNoRows) {
		return byID, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read build manifest: %w", err)
	}
	versions, err := s.catalog.Versions(ctx, m.VersionIds)
	if err != nil {
		return nil, fmt.Errorf("read versions: %w", err)
	}
	out.ProjectID, out.Versions = postgres.ULID(m.ProjectID), int64(len(m.VersionIds))
	out.FirstAt, out.LastAt = m.FirstAt.Time.UTC(), m.LastAt.Time.UTC()
	fetches, err := query.New(s.pool).BuildFirstFetches(ctx, query.BuildFirstFetchesParams{
		ProjectID: m.ProjectID, BuildID: bid, Since: m.FirstAt, Until: m.LastAt,
	})
	if err != nil {
		return nil, fmt.Errorf("read build fetches: %w", err)
	}
	first := make(map[int64]time.Time, len(fetches))
	for _, f := range fetches {
		first[f.VersionID] = f.FirstAt.Time.UTC()
	}
	for _, v := range versions {
		at, ok := first[v.ID]
		if !ok {
			at = out.FirstAt
		}
		byID[v.ID] = &ledger.Component{VersionID: v.ID, Package: v.Package, Version: v.Version, FirstAt: at, Observed: true}
	}
	return byID, nil
}

// declaredComponents adds a build's declared files and the versions they
// name to out and byID.
func (s *Store) declaredComponents(ctx context.Context, bid pgtype.UUID, out *ledger.BuildUsage, byID map[int64]*ledger.Component) error {
	q := query.New(s.pool)
	files, err := q.DeclaredFiles(ctx, bid)
	if err != nil {
		return fmt.Errorf("read declared files: %w", err)
	}
	if len(files) == 0 {
		return nil
	}
	for _, f := range files {
		out.Declared = append(out.Declared, ledger.DeclaredFile{
			SHA256: f.Sha256, File: f.File, Ecosystem: f.Ecosystem, Bytes: f.Bytes,
			Parts: int(f.Parts), PartsReceived: int(f.PartsReceived), DeclaredAt: f.DeclaredAt.Time.UTC(),
		})
	}
	if out.ProjectID == "" { // Declared, but fetched nothing.
		d, err := q.DeclaredBuild(ctx, bid)
		if err != nil {
			return fmt.Errorf("read declared build: %w", err)
		}
		out.ProjectID, out.FirstAt, out.LastAt = postgres.ULID(d.ProjectID), d.FirstAt.Time.UTC(), d.LastAt.Time.UTC()
	}
	rows, err := q.DeclaredComponents(ctx, bid)
	if err != nil {
		return fmt.Errorf("read declared components: %w", err)
	}
	var missing []int64
	scopes := make(map[int64][]string, len(rows))
	for _, r := range rows {
		scopes[r.VersionID] = r.Scopes
		if _, ok := byID[r.VersionID]; !ok {
			missing = append(missing, r.VersionID)
		}
	}
	versions, err := s.catalog.Versions(ctx, missing)
	if err != nil {
		return fmt.Errorf("read declared versions: %w", err)
	}
	for _, v := range versions {
		byID[v.ID] = &ledger.Component{VersionID: v.ID, Package: v.Package, Version: v.Version, FirstAt: out.Declared[0].DeclaredAt}
	}
	for id, sc := range scopes {
		if c, ok := byID[id]; ok {
			c.Declared, c.Scopes = true, slices.DeleteFunc(sc, func(s string) bool { return s == "" })
		}
	}
	return nil
}

func sortComponents(cs []ledger.Component) {
	slices.SortFunc(cs, func(a, b ledger.Component) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.Version, b.Version))
	})
}

// ProjectComponents implements ledger.Service.
func (s *Store) ProjectComponents(ctx context.Context, projectID string, since, until time.Time) ([]ledger.Component, error) {
	pid, err := postgres.UUID(projectID)
	if err != nil {
		return nil, nil //nolint:nilerr // A malformed ID names no project: nothing fetched.
	}
	rows, err := query.New(s.pool).ProjectVersionsBetween(ctx, query.ProjectVersionsBetweenParams{
		ProjectID: pid, Since: pgtype.Date{Time: since.UTC(), Valid: true}, Until: pgtype.Date{Time: until.UTC(), Valid: true},
	})
	if err != nil {
		return nil, fmt.Errorf("read project versions: %w", err)
	}
	ids := make([]int64, len(rows))
	first := make(map[int64]time.Time, len(rows))
	for i, r := range rows {
		ids[i], first[r.VersionID] = r.VersionID, r.FirstSeen.Time.UTC()
	}
	versions, err := s.catalog.Versions(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("read versions: %w", err)
	}
	out := make([]ledger.Component, 0, len(versions))
	for _, v := range versions {
		out = append(out, ledger.Component{VersionID: v.ID, Package: v.Package, Version: v.Version, FirstAt: first[v.ID], Observed: true})
	}
	sortComponents(out)
	return out, nil
}
