//go:build integration

package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/oklog/ulid/v2"

	"github.com/michaelwinser/airlock/internal/cp/blobstore"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/cp/reports"
	"github.com/michaelwinser/airlock/internal/cp/reports/store"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

var t0 = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

type harness struct {
	pool   *pgxpool.Pool
	clk    *clocktest.Fake
	blobs  *blobstore.Store
	store  *store.Store
	runner *jobs.Runner
}

func newHarness(t *testing.T, withStorage bool) *harness {
	t.Helper()
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	ids := id.NewULID(clk)
	queue := jobs.NewQueue(clk, ids)
	h := &harness{pool: pool, clk: clk}
	if withStorage {
		_, key, _ := ed25519.GenerateKey(nil)
		b, err := blobstore.Open(t.Context(), blobstore.Options{URL: "file://" + t.TempDir(), SigningKey: key, Clock: clk})
		if err != nil {
			t.Fatal(err)
		}
		h.blobs = b
	}
	h.store = store.New(store.Options{Pool: pool, Queue: queue, Clock: clk, IDs: ids, Blobs: h.blobs, LinkTTL: time.Minute})
	r, err := jobs.NewRunner(jobs.RunnerOptions{Pool: pool, Clock: clk, Queue: queue, Log: slog.New(slog.DiscardHandler), Poll: time.Millisecond}, h.store.Kinds()...)
	if err != nil {
		t.Fatal(err)
	}
	h.runner = r
	return h
}

func (h *harness) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := h.pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// Fixed IDs: two projects, a build, two versions.
const (
	projA  = "01J00000000000000000000001"
	projB  = "01J00000000000000000000002"
	buildA = "01J00000000000000000000003"
	edge   = "01J00000000000000000000004"
)

func uuidOf(t *testing.T, s string) string {
	t.Helper()
	u, err := ulid.ParseStrict(s)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// seed writes a small ledger through the tables the views publish.
func (h *harness) seed(t *testing.T) {
	t.Helper()
	pa, pb, ba, ed := uuidOf(t, projA), uuidOf(t, projB), uuidOf(t, buildA), uuidOf(t, edge)
	h.exec(t, `INSERT INTO identity.projects (id, org_id, path, created_at) VALUES ($1, '00000000-0000-0000-0000-000000000001', 'team/a', $3), ($2, '00000000-0000-0000-0000-000000000001', 'team/b', $3)`, pa, pb, t0)
	h.exec(t, `INSERT INTO identity.builds (id, project_id, external_id, created_at) VALUES ($1, $2, 'b1', $3)`, ba, pa, t0)
	h.exec(t, `INSERT INTO catalog.packages (purl, ecosystem, first_seen_at, last_seen_at) VALUES ('pkg:npm/left-pad', 'npm', $1, $1), ('pkg:pypi/six', 'pypi', $1, $1)`, t0)
	h.exec(t, `INSERT INTO catalog.versions (package_purl, version, first_seen_at) VALUES ('pkg:npm/left-pad', '1.3.0', $1), ('pkg:pypi/six', '1.16.0', $1)`, t0)
	h.exec(t, `INSERT INTO ledger.usage_summary (project_id, version_id, first_seen, last_seen, build_count, last_build_id)
		SELECT $1, id, $3, $4, 2, $2 FROM catalog.versions`, pa, ba, t0, t0.Add(time.Hour))
	h.exec(t, `INSERT INTO ledger.usage_summary (project_id, version_id, first_seen, last_seen, build_count)
		SELECT $1, id, $2, $2, 0 FROM catalog.versions WHERE version = '1.16.0'`, pb, t0)
	h.exec(t, `CREATE TABLE ledger.usage_events_test PARTITION OF ledger.usage_events FOR VALUES FROM ('2026-12-01') TO ('2027-01-01')`)
	for i := range 7 {
		project := pa
		if i == 6 {
			project = pb
		}
		h.exec(t, `INSERT INTO ledger.usage_events (id, at, received_at, edge_id, identity, project_id, build_id, ecosystem, kind, purl, version, filename, status, cache, bytes, duration_ms, source_ip, user_agent, request_id)
			VALUES (gen_random_uuid(), $1, $1, $2, 'team/a~b1', $3, NULL, 'npm', 'artifact', 'pkg:npm/left-pad', '1.3.0', 'left-pad-1.3.0.tgz', 200, 'hit', 10, 1, '10.0.0.1', 'npm/10', 'r'||$4)`,
			t0.Add(time.Duration(i)*time.Minute), ed, project, fmt.Sprint(i))
	}
}

func (h *harness) run(t *testing.T, req reports.ExportRequest) reports.Export {
	t.Helper()
	req.By = "admin"
	e, err := h.store.CreateExport(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	for {
		ran, err := h.runner.RunOnce(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !ran {
			break
		}
	}
	got, ok, err := h.store.Export(t.Context(), e.ID)
	if err != nil || !ok {
		t.Fatalf("export %s: %v %v", e.ID, ok, err)
	}
	return got
}

func (h *harness) read(t *testing.T, f reports.File) []byte {
	t.Helper()
	r, _, err := h.blobs.Get(t.Context(), f.Key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != f.SHA256 || int64(len(b)) != f.Bytes {
		t.Errorf("%s: sha256 or size does not match the record", f.Name)
	}
	return b
}

func TestExportUsage(t *testing.T) {
	h := newHarness(t, true)
	h.seed(t)
	e := h.run(t, reports.ExportRequest{Dataset: reports.DatasetUsage})
	if e.State != reports.StateDone || len(e.Files) != 1 || e.Files[0].Rows != 3 || e.Files[0].Name != "usage.csv" {
		t.Fatalf("export %+v", e)
	}
	recs, err := csv.NewReader(strings.NewReader(string(h.read(t, e.Files[0])))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(recs[0], ",") != "project,purl,ecosystem,version,first_seen,last_seen,build_count,last_build" || len(recs) != 4 {
		t.Fatalf("csv %q", recs)
	}
	if got := strings.Join(recs[1], ","); got != "team/a,pkg:npm/left-pad,npm,1.3.0,2026-12-25T12:00:00Z,2026-12-25T13:00:00Z,2,b1" {
		t.Errorf("first row %q", got)
	}
	// One project, as JSON lines.
	e = h.run(t, reports.ExportRequest{Dataset: reports.DatasetUsage, Format: reports.FormatJSONL, Project: "team/b"})
	lines := strings.Split(strings.TrimSpace(string(h.read(t, e.Files[0]))), "\n")
	if e.Project != "team/b" || e.Files[0].Rows != 1 || len(lines) != 1 {
		t.Fatalf("project export %+v %q", e, lines)
	}
	var row map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &row); err != nil || row["purl"] != "pkg:pypi/six" || row["build_count"] != 0.0 || row["last_build"] != "" {
		t.Errorf("jsonl row %q: %v", lines[0], err)
	}
	links, err := h.store.Links(t.Context(), e)
	if err != nil || len(links) != 1 || !strings.HasPrefix(links[0].URL, blobstore.DownloadPrefix) || !links[0].Expires.Equal(t0.Add(time.Minute)) {
		t.Errorf("links %+v %v", links, err)
	}
	if list, err := h.store.Exports(t.Context(), 10); err != nil || len(list) != 2 {
		t.Errorf("list: %d %v", len(list), err)
	}
}

func TestExportEvents(t *testing.T) {
	h := newHarness(t, true)
	h.seed(t)
	e := h.run(t, reports.ExportRequest{Dataset: reports.DatasetEvents, Project: "prj_" + projA, Since: t0.Add(time.Minute), Until: t0.Add(5 * time.Minute)})
	if e.State != reports.StateDone || e.Files[0].Rows != 4 {
		t.Fatalf("export %+v", e)
	}
	body := string(h.read(t, e.Files[0]))
	if strings.Contains(body, "10.0.0.1") || strings.Contains(body, "npm/10") {
		t.Error("an export holds a source IP or user agent")
	}
	if !regexp.MustCompile(`(?m)^evt_[0-9A-Z]{26},2026-12-25T12:01:00Z,team/a,,team/a~b1,npm,artifact,pkg:npm/left-pad,1.3.0,left-pad-1.3.0.tgz,200,hit,10,1,r1$`).MatchString(body) {
		t.Errorf("events csv:\n%s", body)
	}
}

// seedPolicy decides both versions (left-pad denied by two rules, one in
// monitor mode; six allowed with matches stored as JSON null) and records
// findings: two on left-pad (one resolved, one external), one on six.
func (h *harness) seedPolicy(t *testing.T) {
	t.Helper()
	h.exec(t, `INSERT INTO policy.decisions (id, version_id, purl, state, shadow_state, matches, created_at, updated_at)
		SELECT gen_random_uuid(), id, package_purl || '@' || version,
		       CASE WHEN version = '1.3.0' THEN 'denied' ELSE 'allowed' END, CASE WHEN version = '1.3.0' THEN 'denied' ELSE 'allowed' END,
		       CASE WHEN version = '1.3.0' THEN '[{"rule":"no-critical","mode":"enforce"},{"rule":"age","mode":"monitor"},{"rule":"age","mode":"monitor"}]'::jsonb ELSE 'null'::jsonb END,
		       $1, $1
		FROM catalog.versions`, t0)
	h.exec(t, `INSERT INTO vuln.advisories (id, modified, summary, severity, cvss_score, aliases, doc, ingested_at, updated_at) VALUES
		('GHSA-1', $1, 'Prototype pollution, "quoted"', 'critical', 9.8, '{CVE-2026-1}', '{}', $1, $1),
		('GHSA-2', $1, 'Old bug', 'low', NULL, '{}', '{}', $1, $1)`, t0)
	h.exec(t, `INSERT INTO vuln.findings (id, advisory_id, version_id, package_purl, version, source, state, first_seen_at, resolved_at, resolved_reason, updated_at)
		SELECT gen_random_uuid(), a, v.id, v.package_purl, v.version, src, st, $1, CASE WHEN st = 'resolved' THEN $1::timestamptz END, CASE WHEN st = 'resolved' THEN 'withdrawn' END, $1
		FROM catalog.versions v, (VALUES ('GHSA-1', 'osv', 'open', '1.3.0'), ('GHSA-2', 'osv', 'resolved', '1.3.0'), ('GHSA-1', 'dtrack', 'open', '1.3.0'), ('GHSA-2', 'osv', 'open', '1.16.0')) x(a, src, st, ver)
		WHERE v.version = x.ver`, t0)
}

func TestExportDecisionsAndFindings(t *testing.T) {
	h := newHarness(t, true)
	h.seed(t)
	h.seedPolicy(t)
	e := h.run(t, reports.ExportRequest{Dataset: reports.DatasetDecisions})
	body := string(h.read(t, e.Files[0]))
	if e.Files[0].Rows != 2 || !regexp.MustCompile(`(?m)^d_[0-9A-Z]{26},pkg:npm/left-pad,npm,1\.3\.0,denied,denied,age;no-critical,2026-12-25T12:00:00Z$`).MatchString(body) ||
		!strings.Contains(body, ",pkg:pypi/six,pypi,1.16.0,allowed,allowed,,") {
		t.Errorf("decisions csv:\n%s", body)
	}
	// team/b used only six.
	e = h.run(t, reports.ExportRequest{Dataset: reports.DatasetFindings, Format: reports.FormatJSONL, Project: "team/b"})
	lines := strings.Split(strings.TrimSpace(string(h.read(t, e.Files[0]))), "\n")
	var row map[string]any
	if e.Files[0].Rows != 1 || json.Unmarshal([]byte(lines[0]), &row) != nil || row["advisory"] != "GHSA-2" || row["cvss"] != nil || row["resolved_at"] != nil {
		t.Errorf("team/b findings: %q", lines)
	}
	e = h.run(t, reports.ExportRequest{Dataset: reports.DatasetFindings})
	recs, err := csv.NewReader(strings.NewReader(string(h.read(t, e.Files[0])))).ReadAll()
	if err != nil || e.Files[0].Rows != 4 || len(recs) != 5 {
		t.Fatalf("findings: %d rows, %v %q", e.Files[0].Rows, err, recs)
	}
	var critical, resolved int
	for _, r := range recs[1:] {
		if r[1] == "GHSA-1" && r[2] == "CVE-2026-1" && r[3] == "critical" && r[4] == "9.8" && r[12] == `Prototype pollution, "quoted"` {
			critical++
		}
		if r[8] == "resolved" && r[10] == "2026-12-25T12:00:00Z" && r[11] == "withdrawn" {
			resolved++
		}
	}
	if critical != 2 || resolved != 1 {
		t.Errorf("findings csv: %d critical (osv and dtrack), %d resolved:\n%q", critical, resolved, recs)
	}
}

// seedReports adds, to seed and seedPolicy: left-pad 1.2.0 used by
// team/b; publish times (left-pad 1.3.0 newest; six 1.17.0, which nobody
// used, newer than 1.16.0); six 1.17.0 pending for 5 hours; the two
// GHSA-1 findings in one group; and refused fetches.
func (h *harness) seedReports(t *testing.T) {
	t.Helper()
	pb := uuidOf(t, projB)
	h.exec(t, `INSERT INTO catalog.versions (package_purl, version, first_seen_at, published_at, source) VALUES
		('pkg:npm/left-pad', '1.2.0', $1, $1::timestamptz - interval '20 days', 'usage'),
		('pkg:pypi/six', '1.17.0', $1, $1::timestamptz - interval '1 day', 'upstream')`, t0)
	h.exec(t, `UPDATE catalog.versions SET published_at = $1::timestamptz - interval '10 days' WHERE version = '1.3.0'`, t0)
	h.exec(t, `UPDATE catalog.versions SET published_at = $1::timestamptz - interval '30 days' WHERE version = '1.16.0'`, t0)
	h.exec(t, `UPDATE catalog.versions SET license = 'MIT' WHERE package_purl = 'pkg:npm/left-pad'`)
	h.exec(t, `INSERT INTO ledger.usage_summary (project_id, version_id, first_seen, last_seen, build_count)
		SELECT $1, id, $2, $2, 1 FROM catalog.versions WHERE version = '1.2.0'`, pb, t0)
	h.exec(t, `INSERT INTO policy.decisions (id, version_id, purl, state, shadow_state, matches, created_at, updated_at)
		SELECT '01900000-0000-0000-0000-0000000000aa', id, 'pkg:pypi/six@1.17.0', 'pending', 'pending', '[{"rule":"new-release","mode":"enforce"}]', $1::timestamptz - interval '9 hours', $1
		FROM catalog.versions WHERE version = '1.17.0'`, t0)
	h.exec(t, `INSERT INTO policy.decision_events (decision_id, from_state, to_state, from_shadow, to_shadow, matches, cause, at) VALUES
		('01900000-0000-0000-0000-0000000000aa', NULL, 'allowed', NULL, 'allowed', '[]', 'new version', $1::timestamptz - interval '9 hours'),
		('01900000-0000-0000-0000-0000000000aa', 'allowed', 'pending', 'allowed', 'pending', '[]', 'policy', $1::timestamptz - interval '5 hours'),
		('01900000-0000-0000-0000-0000000000aa', 'pending', 'pending', 'pending', 'pending', '[]', 'policy', $1::timestamptz - interval '1 hour')`, t0)
	h.exec(t, `UPDATE vuln.findings SET group_id = (SELECT min(id::text)::uuid FROM vuln.findings WHERE advisory_id = 'GHSA-1') WHERE advisory_id = 'GHSA-1'`)
	for _, ev := range []struct {
		project any
		purl    string
		status  int
	}{{pb, "pkg:pypi/six", 403}, {pb, "pkg:pypi/six", 403}, {nil, "pkg:npm/left-pad", 401}} {
		version := "1.17.0"
		if ev.status == 401 {
			version = "1.3.0"
		}
		h.exec(t, `INSERT INTO ledger.usage_events (id, at, received_at, edge_id, identity, project_id, ecosystem, kind, purl, version, filename, status, cache, bytes, duration_ms, user_agent, request_id)
			VALUES (gen_random_uuid(), $1, $1, $2, '', $3, 'pypi', 'artifact', $4, $5, 'f', $6, 'unknown', 0, 1, '', 'r')`,
			t0.Add(-time.Hour), uuidOf(t, edge), ev.project, ev.purl, version, ev.status)
	}
}

// rows renders a report's rows as text, one line each, for comparing.
func rows(r reports.Report) []string {
	out := make([]string, len(r.Rows))
	for i, row := range r.Rows {
		vals := make([]string, len(row))
		for j, v := range row {
			switch x := v.(type) {
			case time.Time:
				vals[j] = x.UTC().Format(time.RFC3339)
			case []string:
				vals[j] = "[" + strings.Join(x, " ") + "]"
			default:
				vals[j] = fmt.Sprint(x)
			}
		}
		out[i] = strings.Join(vals, ",")
	}
	return out
}

func TestReports(t *testing.T) {
	h := newHarness(t, false) // Reports need no storage.
	h.seed(t)
	h.seedPolicy(t)
	h.seedReports(t)
	run := func(name string, p reports.Params) []string {
		t.Helper()
		r, err := h.store.Report(t.Context(), name, p)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(r.Columns) != len(r.Rows[0]) {
			t.Fatalf("%s: %d columns, rows of %d", name, len(r.Columns), len(r.Rows[0]))
		}
		return rows(r)
	}
	for name, tc := range map[string]struct {
		p    reports.Params
		want []string
	}{
		"usage-by-ecosystem": {reports.Params{}, []string{
			"team/a,npm,1,1,2026-12-25T13:00:00Z", "team/a,pypi,1,1,2026-12-25T13:00:00Z",
			"team/b,npm,1,1,2026-12-25T12:00:00Z", "team/b,pypi,1,1,2026-12-25T12:00:00Z",
		}},
		"version-drift": {reports.Params{}, []string{
			"pkg:pypi/six,pypi,1,[1.16.0],1.17.0,2,2",
			"pkg:npm/left-pad,npm,2,[1.2.0 1.3.0],1.3.0,2,1",
		}},
		"pending-age": {reports.Params{}, []string{
			"d_01J0000000000000000000005A,pkg:pypi/six,pypi,1.17.0,2026-12-25T07:00:00Z,5,[new-release]",
		}},
		"exposure": {reports.Params{Since: t0.AddDate(0, 0, -1)}, []string{"2026-12-24T00:00:00Z,0,0,0,0,0", "2026-12-25T00:00:00Z,2,1,0,2,2"}},
		"blocked-fetches": {reports.Params{}, []string{
			"team/b,pypi,pkg:pypi/six,1.17.0,403,2,2026-12-25T11:00:00Z,pending,[new-release],pending approval or a requirement",
			",pypi,pkg:npm/left-pad,1.3.0,401,1,2026-12-25T11:00:00Z,denied,[age no-critical],no valid identity",
		}},
		"license-inventory":          {reports.Params{}, []string{"MIT,[npm],1,2,2", "unknown,[pypi],1,1,2"}},
		"license-inventory, team/b":  {reports.Params{Project: "team/b"}, []string{"MIT,[npm],1,1,1", "unknown,[pypi],1,1,1"}},
		"usage-by-ecosystem, team/b": {reports.Params{Project: "team/b"}, []string{"team/b,npm,1,1,2026-12-25T12:00:00Z", "team/b,pypi,1,1,2026-12-25T12:00:00Z"}},
	} {
		got := run(strings.Split(name, ",")[0], tc.p)
		if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
			t.Errorf("%s:\n got %q\nwant %q", name, got, tc.want)
		}
	}
	var invalid *reports.InvalidError
	if _, err := h.store.Report(t.Context(), "pending-age", reports.Params{Project: "team/a"}); !errors.As(err, &invalid) {
		t.Errorf("a parameter the report does not take: %v", err)
	}
	if _, err := h.store.Report(t.Context(), "exposure", reports.Params{Since: t0, Until: t0.AddDate(0, 0, -1)}); !errors.As(err, &invalid) {
		t.Errorf("since after until: %v", err)
	}
	if _, err := h.store.Report(t.Context(), "nope", reports.Params{}); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("unknown report: %v", err)
	}
	if got := len(h.store.Catalog()); got != 6 {
		t.Errorf("catalog: %d reports", got)
	}
}

// TestExportPages: a dataset larger than one page is exported whole.
func TestExportPages(t *testing.T) {
	h := newHarness(t, true)
	h.seed(t)
	h.exec(t, `INSERT INTO ledger.usage_events (id, at, received_at, edge_id, identity, ecosystem, kind, purl, version, filename, status, cache, bytes, duration_ms, user_agent, request_id)
		SELECT gen_random_uuid(), $1::timestamptz + n * interval '1 second', $1, $2, 'x', 'npm', 'artifact', 'pkg:npm/x', '1', 'x.tgz', 200, 'miss', 1, 1, '', 'p'||n FROM generate_series(1, 12001) n`,
		t0, uuidOf(t, edge))
	e := h.run(t, reports.ExportRequest{Dataset: reports.DatasetEvents, Format: reports.FormatJSONL})
	if e.Files[0].Rows != 12008 {
		t.Fatalf("rows %d, want 12008", e.Files[0].Rows)
	}
	if n := strings.Count(string(h.read(t, e.Files[0])), "\n"); n != 12008 {
		t.Errorf("lines %d", n)
	}
}

func TestExportRefusals(t *testing.T) {
	h := newHarness(t, false)
	if _, err := h.store.CreateExport(t.Context(), reports.ExportRequest{Dataset: reports.DatasetUsage, By: "admin"}); !errors.Is(err, reports.ErrNoStorage) {
		t.Errorf("without storage: %v", err)
	}
	h = newHarness(t, true)
	var invalid *reports.InvalidError
	for name, req := range map[string]reports.ExportRequest{
		"dataset": {Dataset: "secrets"},
		"format":  {Dataset: reports.DatasetUsage, Format: "xlsx"},
		"window":  {Dataset: reports.DatasetUsage, Since: t0},
		"order":   {Dataset: reports.DatasetEvents, Since: t0, Until: t0},
		"id":      {Dataset: reports.DatasetUsage, Project: "prj_nope"},
	} {
		if _, err := h.store.CreateExport(t.Context(), req); !errors.As(err, &invalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := h.store.CreateExport(t.Context(), reports.ExportRequest{Dataset: reports.DatasetUsage, Project: "no/such"}); !errors.Is(err, reports.ErrNotFound) {
		t.Errorf("unknown project: %v", err)
	}
	if _, ok, err := h.store.Export(t.Context(), "exp_nope"); ok || err != nil {
		t.Errorf("unknown export: %v %v", ok, err)
	}
}

// TestPublishedViews: query/published_views.sql declares each view as the
// database has it, so sqlc's types cannot drift from the contracts.
func TestPublishedViews(t *testing.T) {
	pool, _ := pgtest.New(t)
	src, err := os.ReadFile("query/published_views.sql")
	if err != nil {
		t.Fatal(err)
	}
	tables := regexp.MustCompile(`(?s)CREATE TABLE (\w+)\.(\w+) \((.*?)\n\);`).FindAllStringSubmatch(string(src), -1)
	if len(tables) == 0 {
		t.Fatal("no declarations")
	}
	col := regexp.MustCompile(`^\s*(\w+)\s+(\w+(?:\[\])?)`)
	for _, tb := range tables {
		var want []string
		for _, line := range strings.Split(strings.TrimSpace(tb[3]), "\n") {
			m := col.FindStringSubmatch(line)
			want = append(want, m[1]+" "+m[2])
		}
		got := viewColumns(t.Context(), t, pool, tb[1], tb[2])
		if strings.Join(got, ", ") != strings.Join(want, ", ") {
			t.Errorf("%s.%s:\n declared %v\n database %v", tb[1], tb[2], want, got)
		}
	}
}

func viewColumns(ctx context.Context, t *testing.T, pool *pgxpool.Pool, schema, view string) []string {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT c.column_name, c.udt_name FROM information_schema.columns c
		JOIN information_schema.views v ON v.table_schema = c.table_schema AND v.table_name = c.table_name
		WHERE c.table_schema = $1 AND c.table_name = $2 ORDER BY c.ordinal_position`, schema, view)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	names := map[string]string{"int4": "integer", "int8": "bigint", "float4": "real", "_text": "text[]"}
	var out []string
	for rows.Next() {
		var name, typ string
		if err := rows.Scan(&name, &typ); err != nil {
			t.Fatal(err)
		}
		if n, ok := names[typ]; ok {
			typ = n
		}
		out = append(out, name+" "+typ)
	}
	return out
}
