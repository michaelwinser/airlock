//go:build integration

package archive

import (
	"crypto/ed25519"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/michaelwinser/airlock/internal/cp/blobstore"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

var now = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

type harness struct {
	clk  *clocktest.Fake
	pool *pgxpool.Pool
	dir  string
	a    *Archiver
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	pool, _ := pgtest.New(t)
	clk := clocktest.New(now)
	dir := t.TempDir()
	_, key, _ := ed25519.GenerateKey(nil)
	blobs, err := blobstore.Open(t.Context(), blobstore.Options{URL: "file://" + dir, SigningKey: key, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	ids := id.NewULID(clk)
	return &harness{pool: pool, dir: dir, clk: clk, a: New(Options{
		Pool: pool, Blobs: blobs, Clock: clk, IDs: ids, Queue: jobs.NewQueue(clk, ids), Log: slog.New(slog.DiscardHandler),
		Hot: 60 * 24 * time.Hour, TempDir: t.TempDir(),
	})}
}

func (h *harness) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := h.pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (h *harness) count(t *testing.T, sql string) int64 {
	t.Helper()
	var n int64
	if err := h.pool.QueryRow(t.Context(), sql).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// seed creates the months' partitions and n events in each, every column
// set (and the nullable ones NULL in every other row).
func (h *harness) seed(t *testing.T, n int, months ...time.Time) {
	t.Helper()
	for _, m := range months {
		h.exec(t, "CREATE TABLE ledger.usage_events_"+m.Format("2006_01")+" PARTITION OF ledger.usage_events FOR VALUES FROM ('"+
			m.Format(time.DateOnly)+"') TO ('"+m.AddDate(0, 1, 0).Format(time.DateOnly)+"')")
		h.exec(t, `INSERT INTO ledger.usage_events (id, at, received_at, edge_id, identity, project_id, build_id, ecosystem, kind, purl, version, version_id, filename, status, cache, bytes, duration_ms, source_ip, user_agent, request_id)
			SELECT gen_random_uuid(), $1::timestamptz + i * interval '1 minute', $1::timestamptz + i * interval '1 minute' + interval '2 seconds',
			       '01900000-0000-0000-0000-000000000001', 'team/a~b' || i,
			       CASE WHEN i % 2 = 0 THEN '01900000-0000-0000-0000-000000000002'::uuid END,
			       CASE WHEN i % 2 = 0 THEN gen_random_uuid() END,
			       'npm', 'artifact', 'pkg:npm/x', '1.' || i, CASE WHEN i % 2 = 0 THEN i END, 'x-1.' || i || '.tgz', 200, 'hit', i * 10, i,
			       CASE WHEN i % 2 = 0 THEN '10.0.0.' || (i % 250) END::inet, 'npm/10', 'req-' || i
			FROM generate_series(1, $2::int) i`, m, n)
	}
}

func month(y int, m time.Month) time.Time { return time.Date(y, m, 1, 0, 0, 0, 0, time.UTC) }

// TestSweepRoundTrip is the archive's exit criterion: a month past
// ledger.hot is moved to storage whole, and the file holds exactly the
// rows that were in PostgreSQL, every column; newer months stay.
func TestSweepRoundTrip(t *testing.T) {
	h := newHarness(t)
	sep, oct, dec := month(2026, 9), month(2026, 10), month(2026, 12)
	// More than one page, so paging is exercised.
	h.seed(t, page+7, sep)
	h.seed(t, 5, oct, dec)
	want := h.dbRows(t, "ledger.usage_events", "2026-10-01")

	// ledger.hot is 60 days: the cutoff is 26 October, so only September
	// has ended before it.
	segs, err := h.a.Sweep(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(segs) != 1 || !segs[0].Period.Equal(sep) || segs[0].Rows != int64(page+7) || segs[0].Key != "ledger/usage_events/month=2026-09/usage_events-2026-09.parquet" {
		t.Fatalf("segments %+v", segs)
	}
	if n := h.count(t, "SELECT count(*) FROM pg_class WHERE relname = 'usage_events_2026_09'"); n != 0 {
		t.Error("September's partition was not dropped")
	}
	if n := h.count(t, "SELECT count(*) FROM ledger.usage_events"); n != 10 {
		t.Errorf("%d events left, want October's and December's 10", n)
	}
	if n := h.count(t, "SELECT count(*) FROM audit.log WHERE action = 'ledger.archive' AND target = 'ledger:2026-09' AND actor = 'system'"); n != 1 {
		t.Errorf("audit entries: %d", n)
	}

	compareFile(t, filepath.Join(h.dir, filepath.FromSlash(segs[0].Key)), want)

	listed, err := h.a.Segments(t.Context())
	if err != nil || len(listed) != 1 || listed[0].SHA256 != segs[0].SHA256 {
		t.Errorf("segments %+v %v", listed, err)
	}
	// Idempotent: nothing more is due.
	if again, err := h.a.Sweep(t.Context()); err != nil || len(again) != 0 {
		t.Errorf("second sweep: %+v %v", again, err)
	}
}

// dbRows reads the events before a date, in ID order, as the archive
// would write them.
func (h *harness) dbRows(t *testing.T, table, before string) []Row {
	t.Helper()
	rows, err := h.pool.Query(t.Context(), `SELECT id, at, received_at, edge_id, identity, project_id, build_id, ecosystem, kind, purl, version, version_id,
		filename, status, cache, bytes, duration_ms, coalesce(host(source_ip), ''), user_agent, request_id
		FROM `+table+` WHERE at < $1 ORDER BY id`, before)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r query.ArchivePageRow
		if err := rows.Scan(&r.ID, &r.At, &r.ReceivedAt, &r.EdgeID, &r.Identity, &r.ProjectID, &r.BuildID, &r.Ecosystem, &r.Kind, &r.Purl, &r.Version,
			&r.VersionID, &r.Filename, &r.Status, &r.Cache, &r.Bytes, &r.DurationMs, &r.SourceIp, &r.UserAgent, &r.RequestID); err != nil {
			t.Fatal(err)
		}
		out = append(out, rowOf(r))
	}
	return out
}

// compareFile checks that an archive file holds exactly want.
func compareFile(t *testing.T, path string, want []Row) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	st, _ := f.Stat()
	var got []Row
	if _, err := readFile(f, st.Size(), func(r Row) error { got = append(got, r); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("file holds %d rows, want %d", len(got), len(want))
	}
	ips := 0
	for i := range want {
		if !equalRow(got[i], want[i]) {
			t.Fatalf("row %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
		if got[i].SourceIP != nil {
			ips++
		}
	}
	if ips != len(got)/2 {
		t.Errorf("%d of %d rows have a source IP, want half", ips, len(got))
	}
}

func equalRow(a, b Row) bool {
	s := func(p *string) string {
		if p == nil {
			return "<nil>"
		}
		return *p
	}
	v := func(p *int64) int64 {
		if p == nil {
			return -1
		}
		return *p
	}
	return a.ID == b.ID && a.At.Equal(b.At) && a.ReceivedAt.Equal(b.ReceivedAt) && a.EdgeID == b.EdgeID && a.Identity == b.Identity &&
		s(a.ProjectID) == s(b.ProjectID) && s(a.BuildID) == s(b.BuildID) && a.Ecosystem == b.Ecosystem && a.Kind == b.Kind &&
		a.Purl == b.Purl && a.Version == b.Version && v(a.VersionID) == v(b.VersionID) && a.Filename == b.Filename &&
		a.Status == b.Status && a.Cache == b.Cache && a.Bytes == b.Bytes && a.DurationMS == b.DurationMS &&
		s(a.SourceIP) == s(b.SourceIP) && a.UserAgent == b.UserAgent && a.RequestID == b.RequestID
}

// TestVerifyRefusesAlteredFile: a file that is not what was written fails
// verification, so its month is not dropped.
func TestVerifyRefusesAlteredFile(t *testing.T) {
	h := newHarness(t)
	sep := month(2026, 9)
	h.seed(t, 20, sep)
	seg := ledger.Segment{Period: sep, Key: Key(sep)}
	wrote, err := h.a.write(t.Context(), sep, &seg)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.a.verify(t.Context(), seg, wrote); err != nil {
		t.Fatalf("an intact file: %v", err)
	}
	path := filepath.Join(h.dir, filepath.FromSlash(seg.Key))
	b, _ := os.ReadFile(path)
	b[len(b)/2] ^= 0xff
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.a.verify(t.Context(), seg, wrote); err == nil || !strings.Contains(err.Error(), "not the") {
		t.Errorf("an altered file: %v", err)
	}
	other := wrote
	other.ids = append([]byte{}, wrote.ids...)
	other.ids[0] ^= 1
	if err := os.WriteFile(path, mustRewrite(t, h, sep, &seg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.a.verify(t.Context(), seg, other); err == nil {
		t.Error("a file with other events verified")
	}
}

func mustRewrite(t *testing.T, h *harness, m time.Time, seg *ledger.Segment) []byte {
	t.Helper()
	if _, err := h.a.write(t.Context(), m, seg); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(h.dir, filepath.FromSlash(seg.Key)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSweepRefusesRecordedMonth: a month recorded as archived whose
// partition exists again is left alone, loudly.
func TestSweepRefusesRecordedMonth(t *testing.T) {
	h := newHarness(t)
	sep := month(2026, 9)
	h.seed(t, 3, sep)
	h.exec(t, `INSERT INTO ledger.archive_segments (period, key, rows, bytes, sha256, ids_sha256, archived_at) VALUES ('2026-09-01', 'k', 1, 1, '', '', now())`)
	if _, err := h.a.Sweep(t.Context()); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("sweep: %v", err)
	}
	if n := h.count(t, "SELECT count(*) FROM ledger.usage_events"); n != 3 {
		t.Errorf("%d events left", n)
	}
}

// TestSweepOffWithoutHot: ledger.hot 0 keeps everything.
func TestSweepOffWithoutHot(t *testing.T) {
	h := newHarness(t)
	h.seed(t, 3, month(2020, 1))
	h.a.opts.Hot = 0
	if segs, err := h.a.Sweep(t.Context()); err != nil || len(segs) != 0 {
		t.Errorf("sweep: %+v %v", segs, err)
	}
}

// rehydrate asks for a month and runs the load job as the runner would.
func (h *harness) rehydrate(t *testing.T, m time.Time, attempt int) ledger.Segment {
	t.Helper()
	seg, err := h.a.Rehydrate(t.Context(), "alice", m, 3*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if seg.Rehydrated == nil || seg.Rehydrated.State != ledger.RehydrateQueued || seg.Rehydrated.Table != "ledger.rehydrated_"+m.Format("2006_01") {
		t.Fatalf("requested %+v", seg.Rehydrated)
	}
	_ = h.a.load(t.Context(), jobs.Job{Kind: KindRehydrate, Attempt: attempt, Payload: []byte(`{"month":"` + m.Format("2006-01") + `"}`)})
	segs, err := h.a.Segments(t.Context())
	if err != nil || len(segs) != 1 {
		t.Fatalf("segments %+v %v", segs, err)
	}
	return segs[0]
}

// TestRehydrateRoundTrip is the roadmap's exit check: archive a month,
// rehydrate it, and the rows (every column), their count and the IDs'
// checksum match what was in PostgreSQL. Expired, the copy is dropped and
// the archive keeps the month.
func TestRehydrateRoundTrip(t *testing.T) {
	h := newHarness(t)
	sep := month(2026, 9)
	h.seed(t, 1234, sep)
	want := h.dbRows(t, "ledger.usage_events", "2026-10-01")
	if _, err := h.a.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	seg := h.rehydrate(t, sep, 1)
	if r := seg.Rehydrated; r.State != ledger.RehydrateReady || r.Rows != 1234 || r.By != "alice" || !r.ExpiresAt.Equal(now.Add(3*24*time.Hour)) {
		t.Fatalf("rehydrated %+v", r)
	}
	got := h.dbRows(t, "ledger.rehydrated_2026_09", "2026-10-01")
	if len(got) != len(want) {
		t.Fatalf("%d rows rehydrated, want %d", len(got), len(want))
	}
	for i := range want {
		if !equalRow(got[i], want[i]) {
			t.Fatalf("row %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
	if n := h.count(t, "SELECT count(*) FROM ledger.usage_events"); n != 0 {
		t.Errorf("rehydrating put %d events back in the hot ledger", n)
	}
	if n := h.count(t, "SELECT count(*) FROM audit.log WHERE action = 'ledger.rehydrate' AND actor = 'alice'"); n != 1 {
		t.Errorf("audit entries: %d", n)
	}
	// Asking again extends, without loading again.
	if s, err := h.a.Rehydrate(t.Context(), "bob", sep, 30*24*time.Hour); err != nil || s.Rehydrated.State != ledger.RehydrateReady || !s.Rehydrated.ExpiresAt.Equal(now.Add(30*24*time.Hour)) {
		t.Errorf("extend: %+v %v", s.Rehydrated, err)
	}
	h.clk.Advance(31 * 24 * time.Hour)
	if err := h.a.expire(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := h.count(t, "SELECT count(*) FROM pg_class WHERE relname = 'rehydrated_2026_09'"); n != 0 {
		t.Error("the expired copy was not dropped")
	}
	if segs, _ := h.a.Segments(t.Context()); len(segs) != 1 || segs[0].Rehydrated != nil {
		t.Errorf("after expiry %+v", segs)
	}
}

// TestRehydrateRefuses: a month not archived, and an archive file that is
// not what the sweep recorded, which is marked failed after the last
// attempt and loads nothing.
func TestRehydrateRefuses(t *testing.T) {
	h := newHarness(t)
	if _, err := h.a.Rehydrate(t.Context(), "alice", month(2026, 9), time.Hour); err == nil {
		t.Error("a TTL under a day was accepted")
	}
	if _, err := h.a.Rehydrate(t.Context(), "alice", month(2026, 9), 24*time.Hour); !errors.Is(err, ledger.ErrNotArchived) {
		t.Errorf("not archived: %v", err)
	}
	sep := month(2026, 9)
	h.seed(t, 10, sep)
	if _, err := h.a.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(h.dir, filepath.FromSlash(Key(sep)))
	b, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(b, 0), 0o600); err != nil {
		t.Fatal(err)
	}
	seg := h.rehydrate(t, sep, rehydrateAttempts)
	if r := seg.Rehydrated; r.State != ledger.RehydrateFailed || !strings.Contains(r.Error, "not the file the sweep recorded") {
		t.Errorf("rehydrated %+v", r)
	}
	if n := h.count(t, "SELECT count(*) FROM pg_class WHERE relname = 'rehydrated_2026_09'"); n != 0 {
		t.Error("a failed load left a table")
	}
}
