//go:build integration

package match_test

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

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
	t          *testing.T
	cat        *catalogstore.Store
	vulns      *store.Store
	m          *match.Matcher
	clk        *clocktest.Fake
	pool       *pgxpool.Pool
	changes    []vuln.FindingChange
	considered [][]int64
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	e := &env{t: t, cat: catalogstore.New(pool, nil), vulns: store.New(pool, clk), clk: clk, pool: pool}
	e.m = match.New(match.Options{
		Store: e.vulns, Catalog: e.cat, IDs: id.NewULID(clk), Clock: clk, Log: slog.New(slog.DiscardHandler),
		Changed: func(_ context.Context, _ *store.Matching, cs []vuln.FindingChange) error {
			e.changes = append(e.changes, cs...)
			return nil
		},
		Considered: func(_ context.Context, _ pgx.Tx, ids []int64, _ string) error {
			e.considered = append(e.considered, ids)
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
	e.publishAs("T-1", nil, fixed, withdrawn)
}

// publishAs stores a version of an advisory with these aliases affecting
// left-pad before fixed.
func (e *env) publishAs(id string, aliases []string, fixed string, withdrawn bool) {
	e.t.Helper()
	e.clk.Advance(time.Minute)
	w := ""
	if withdrawn {
		w = fmt.Sprintf(`,"withdrawn":%q`, e.clk.Now().Format(time.RFC3339))
	}
	as := "[]"
	if len(aliases) > 0 {
		as = `["` + strings.Join(aliases, `","`) + `"]`
	}
	a, err := vuln.ParseOSV(fmt.Appendf(nil, `{"id":%q,"aliases":%s,"modified":%q%s,"affected":[{"package":{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`,
		id, as, e.clk.Now().Format(time.RFC3339), w, fixed))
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
	e.took("created 1.0.0 ;") // Reopened: to a receiver, new again.
	e.publish("1.1.0", true)  // Withdrawn.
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
	// Both times, policy is told to decide both versions again.
	if len(e.considered) != 2 || len(e.considered[1]) != 2 {
		t.Errorf("considered %v; want both versions, twice", e.considered)
	}
	open, err := e.vulns.OpenAdvisories(ctx, []int64{vs[0].ID, vs[1].ID})
	if err != nil || len(open) != 1 || len(open[vs[0].ID]) != 1 || open[vs[0].ID][0].ID != "T-1" {
		t.Errorf("OpenAdvisories = %+v, %v; want T-1 for 1.5.0 only", open, err)
	}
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

func TestAliasesGroup(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	vs := e.seen("1.0.0", "2.0.0")
	e.publishAs("T-1", []string{"CVE-9"}, "2.0.0", false)
	if err := e.m.Advisory(ctx, "T-1"); err != nil {
		t.Fatal(err)
	}
	e.took("created 1.0.0 ;")
	// A second advisory of the same vulnerability joins the open group:
	// nothing new to tell.
	e.publishAs("T-2", []string{"CVE-9"}, "2.0.0", false)
	if err := e.m.Advisory(ctx, "T-2"); err != nil {
		t.Fatal(err)
	}
	e.took("")
	open := e.findings(vuln.Filter{})
	if len(open) != 1 || open[0].Advisory.ID != "T-1" || !slices.Equal(open[0].AlsoKnownAs, []string{"CVE-9", "T-2"}) {
		t.Fatalf("grouped: %+v", open)
	}
	group := open[0].ID
	for name, want := range map[string]string{"CVE-9": "T-1", "T-2": "T-2"} {
		a, fs, ok, err := e.vulns.Advisory(ctx, name)
		if err != nil || !ok || a.ID != want || len(fs) != 1 || fs[0].ID != group {
			t.Errorf("advisory %s: %+v %+v %v %v", name, a, fs, ok, err)
		}
	}

	// One withdrawn: still open, shown by the other.
	e.publishAs("T-1", []string{"CVE-9"}, "2.0.0", true)
	if err := e.m.Advisory(ctx, "T-1"); err != nil {
		t.Fatal(err)
	}
	e.took("")
	if open := e.findings(vuln.Filter{}); len(open) != 1 || open[0].ID != group || open[0].Advisory.ID != "T-2" {
		t.Errorf("one withdrawn: %+v", open)
	}
	// Both: resolved, once.
	e.publishAs("T-2", []string{"CVE-9"}, "2.0.0", true)
	if err := e.m.Advisory(ctx, "T-2"); err != nil {
		t.Fatal(err)
	}
	e.took("resolved 1.0.0 withdrawn;")
	all := e.findings(vuln.Filter{States: []string{vuln.StateOpen, vuln.StateResolved}})
	if len(all) != 1 || all[0].ID != group || all[0].State != vuln.StateResolved || all[0].Reason != vuln.ReasonWithdrawn {
		t.Errorf("both withdrawn: %+v", all)
	}

	e.regroupsLegacy(vs, group)
}

// regroupsLegacy checks that findings from before grouping (group_id
// NULL) are grouped by matching again, which tells nothing new.
func (e *env) regroupsLegacy(vs []catalog.Version, group string) {
	t, ctx := e.t, e.t.Context()
	if _, err := e.pool.Exec(ctx, "UPDATE vuln.findings SET group_id = NULL"); err != nil {
		t.Fatal(err)
	}
	if ungrouped, err := e.vulns.Ungrouped(ctx); err != nil || !ungrouped {
		t.Fatalf("Ungrouped = %v, %v", ungrouped, err)
	}
	if n := len(e.findings(vuln.Filter{States: []string{vuln.StateResolved}})); n != 2 {
		t.Errorf("ungrouped: %d findings, want 2", n)
	}
	if err := e.m.Versions(ctx, vs); err != nil {
		t.Fatal(err)
	}
	e.took("")
	if ungrouped, err := e.vulns.Ungrouped(ctx); err != nil || ungrouped {
		t.Errorf("after matching: Ungrouped = %v, %v", ungrouped, err)
	}
	if got := e.findings(vuln.Filter{States: []string{vuln.StateResolved}}); len(got) != 1 || got[0].ID != group {
		t.Errorf("regrouped: %+v", got)
	}
}

func (e *env) findings(f vuln.Filter) []vuln.Report {
	e.t.Helper()
	got, _, err := e.vulns.Findings(e.t.Context(), f, vuln.Page{})
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}
