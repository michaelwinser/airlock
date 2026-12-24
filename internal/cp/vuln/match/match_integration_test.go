//go:build integration

package match_test

import (
	"context"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	catalogstore "github.com/michaelwinser/airlock/internal/cp/catalog/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/match"
	"github.com/michaelwinser/airlock/internal/cp/vuln/store"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

type env struct {
	t       *testing.T
	cat     *catalogstore.Store
	vulns   *store.Store
	m       *match.Matcher
	clk     *clocktest.Fake
	changes []vuln.FindingChange
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	e := &env{t: t, cat: catalogstore.New(pool, nil), vulns: store.New(pool, clk), clk: clk}
	e.m = match.New(match.Options{
		Store: e.vulns, Catalog: e.cat, IDs: id.NewULID(clk), Log: slog.New(slog.DiscardHandler),
		Changed: func(_ context.Context, _ *store.Matching, cs []vuln.FindingChange) error {
			e.changes = append(e.changes, cs...)
			return nil
		},
	})
	return e
}

func (e *env) seen(versions ...string) []catalog.Version {
	e.t.Helper()
	var seen []catalog.Seen
	for _, v := range versions {
		seen = append(seen, catalog.Seen{Ecosystem: "npm", Package: "pkg:npm/left-pad", Version: v, At: t0})
	}
	ids, err := e.cat.Record(e.t.Context(), seen)
	if err != nil {
		e.t.Fatal(err)
	}
	out := make([]catalog.Version, 0, len(versions))
	for _, v := range versions {
		k := catalog.VersionKey{Package: "pkg:npm/left-pad", Version: v}
		out = append(out, catalog.Version{ID: ids[k], VersionKey: k})
	}
	return out
}

// publish stores a version of advisory T-1 affecting left-pad before fixed.
func (e *env) publish(fixed string, withdrawn bool) {
	e.t.Helper()
	e.clk.Advance(time.Minute)
	w := ""
	if withdrawn {
		w = fmt.Sprintf(`,"withdrawn":%q`, e.clk.Now().Format(time.RFC3339))
	}
	a, err := vuln.ParseOSV(fmt.Appendf(nil, `{"id":"T-1","modified":%q%s,"affected":[{"package":{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`,
		e.clk.Now().Format(time.RFC3339), w, fixed))
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.vulns.Upsert(e.t.Context(), []vuln.Advisory{a}, func(context.Context, pgx.Tx, []string) error { return nil }); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) took(want string) {
	e.t.Helper()
	got := ""
	for _, c := range e.changes {
		got += fmt.Sprintf("%s %s %s;", c.Change, c.Version, c.Reason)
	}
	if got != want {
		e.t.Errorf("changes %q, want %q", got, want)
	}
	e.changes = nil
}

func TestAdvisoryLifecycle(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	e.seen("1.0.0", "1.1.0")
	e.publish("1.1.0", false)
	if err := e.m.Advisory(ctx, "T-1"); err != nil {
		t.Fatal(err)
	}
	e.took("created 1.0.0 ;")
	if err := e.m.Advisory(ctx, "T-1"); err != nil { // Idempotent.
		t.Fatal(err)
	}
	e.took("")

	e.publish("1.2.0", false) // Ranges widen: 1.1.0 is affected too.
	if err := e.m.Advisory(ctx, "T-1"); err != nil {
		t.Fatal(err)
	}
	e.took("created 1.1.0 ;")
	e.publish("1.0.0", false) // Narrow: neither is affected now.
	if err := e.m.Advisory(ctx, "T-1"); err != nil {
		t.Fatal(err)
	}
	e.took("resolved 1.0.0 not_affected;resolved 1.1.0 not_affected;")
	e.publish("1.1.0", false) // Back again: the finding reopens.
	if err := e.m.Advisory(ctx, "T-1"); err != nil {
		t.Fatal(err)
	}
	e.took("reopened 1.0.0 ;")
	e.publish("1.1.0", true) // Withdrawn.
	if err := e.m.Advisory(ctx, "T-1"); err != nil {
		t.Fatal(err)
	}
	e.took("resolved 1.0.0 withdrawn;")
	if err := e.m.Advisory(ctx, "NO-SUCH"); err != nil {
		t.Errorf("unknown advisory: %v", err)
	}
}

func TestNewVersionsAreMatched(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	e.publish("2.0.0", false)
	vs := e.seen("1.5.0", "2.0.0")
	if err := e.m.Versions(ctx, vs); err != nil {
		t.Fatal(err)
	}
	e.took("created 1.5.0 ;")
	if err := e.m.Versions(ctx, vs); err != nil {
		t.Fatal(err)
	}
	e.took("")
}

func TestReports(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	vs := e.seen("1.0.0", "1.1.0", "2.0.0")
	e.publish("2.0.0", false)
	if err := e.m.Versions(ctx, vs); err != nil {
		t.Fatal(err)
	}
	all, next, err := e.vulns.Findings(ctx, vuln.Filter{}, vuln.Page{})
	if err != nil || len(all) != 2 || next != "" || all[0].FixedIn != "2.0.0" || all[0].Advisory.ID != "T-1" {
		t.Fatalf("org-wide: %+v %q %v", all, next, err)
	}
	first, next, err := e.vulns.Findings(ctx, vuln.Filter{}, vuln.Page{Limit: 1})
	if err != nil || len(first) != 1 || next == "" {
		t.Fatalf("page 1: %+v %q %v", first, next, err)
	}
	second, last, err := e.vulns.Findings(ctx, vuln.Filter{}, vuln.Page{Limit: 1, Cursor: next})
	if err != nil || len(second) != 1 || last != "" || second[0].ID == first[0].ID {
		t.Errorf("page 2: %+v %q %v", second, last, err)
	}
	if _, _, err := e.vulns.Findings(ctx, vuln.Filter{}, vuln.Page{Cursor: "garbage"}); err == nil {
		t.Error("a bad cursor was accepted")
	}
	for name, tc := range map[string]struct {
		f    vuln.Filter
		want int
	}{
		"one version":       {vuln.Filter{Scoped: true, VersionIDs: []int64{vs[0].ID}}, 1},
		"no versions":       {vuln.Filter{Scoped: true}, 0},
		"package":           {vuln.Filter{Package: "pkg:npm/left-pad"}, 2},
		"other package":     {vuln.Filter{Package: "pkg:npm/right-pad"}, 0},
		"critical or worse": {vuln.Filter{Severity: vuln.SeverityCritical}, 0}, // T-1 has no severity: unknown.
		"resolved only":     {vuln.Filter{States: []string{vuln.StateResolved}}, 0},
	} {
		got, _, err := e.vulns.Findings(ctx, tc.f, vuln.Page{})
		if err != nil || len(got) != tc.want {
			t.Errorf("%s: %d findings, want %d (%v)", name, len(got), tc.want, err)
		}
	}
	a, findings, ok, err := e.vulns.Advisory(ctx, "T-1")
	if err != nil || !ok || a.ID != "T-1" || len(findings) != 2 {
		t.Errorf("advisory: %+v %d %v %v", a, len(findings), ok, err)
	}
	if _, _, ok, err := e.vulns.Advisory(ctx, "NOPE"); ok || err != nil {
		t.Errorf("unknown advisory: %v %v", ok, err)
	}
}
