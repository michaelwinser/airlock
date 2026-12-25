//go:build integration

package decide_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	catalogstore "github.com/michaelwinser/airlock/internal/cp/catalog/store"
	identitystore "github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/decide"
	policystore "github.com/michaelwinser/airlock/internal/cp/policy/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

var t0 = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// advisories is a fake vuln module.
type advisories map[int64][]rules.Advisory

func (a advisories) OpenAdvisories(_ context.Context, ids []int64) (map[int64][]rules.Advisory, error) {
	out := map[int64][]rules.Advisory{}
	for _, id := range ids {
		if v, ok := a[id]; ok {
			out[id] = v
		}
	}
	return out, nil
}

const starter = `apiVersion: airlock/v1
kind: Policy
spec:
  rules:
    - name: deny-malware
      when: 'advisories.exists(a, a.id.startsWith("MAL-"))'
      effect: deny
      mode: enforce
    - name: deny-critical
      when: 'advisories.exists(a, a.severity == "critical")'
      effect: deny
    - name: admission-only
      effect: deny
      mode: enforce
      stage: admission
`

type env struct {
	t        *testing.T
	policies *policystore.Store
	decider  *decide.Decider
	ids      map[string]int64
	key      ed25519.PrivateKey
	clk      *clocktest.Fake
}

func setup(t *testing.T, facts func(map[string]int64) advisories) *env {
	t.Helper()
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	gen := id.NewULID(clk)
	cat := catalogstore.New(pool, nil)
	got, err := cat.Record(t.Context(), []catalog.Seen{
		{Ecosystem: "npm", Package: "pkg:npm/evil", Version: "1.0.0", At: t0},
		{Ecosystem: "npm", Package: "pkg:npm/%40acme/ok", Version: "2.0.0", At: t0},
		{Ecosystem: "pypi", Package: "pkg:pypi/crit", Version: "3.0", At: t0},
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	for k, v := range got {
		ids[k.Package+"@"+k.Version] = v
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	ps := policystore.New(pool, clk, identitystore.New(pool, clk, gen), gen, key)
	d := decide.New(decide.Options{
		Store: ps, Catalog: cat, Advisories: facts(ids), Queue: jobs.NewQueue(clk, gen), Clock: clk,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return &env{t: t, policies: ps, decider: d, ids: ids, key: key, clk: clk}
}

func (e *env) run(kind string, p decide.Payload) {
	e.t.Helper()
	raw, _ := json.Marshal(p)
	for _, k := range e.decider.Kinds() {
		if k.Name == kind {
			if err := k.Handle(e.t.Context(), jobs.Job{Kind: kind, Payload: raw, Attempt: 1}); err != nil {
				e.t.Fatal(err)
			}
			return
		}
	}
	e.t.Fatalf("no kind %s", kind)
}

func (e *env) decision(purl string) (policy.Decision, []policy.DecisionEvent) {
	e.t.Helper()
	d, events, err := e.policies.DecisionFor(e.t.Context(), purl)
	if err != nil {
		e.t.Fatal(err)
	}
	return d, events
}

func TestDecide(t *testing.T) {
	e := setup(t, func(ids map[string]int64) advisories {
		return advisories{
			ids["pkg:npm/evil@1.0.0"]: {{ID: "MAL-2026-1", Severity: "critical", Aliases: []string{}}},
			ids["pkg:pypi/crit@3.0"]:  {{ID: "GHSA-c", Severity: "critical", Aliases: []string{"CVE-2026-1"}}},
		}
	})
	ctx := t.Context()

	// With no policy, every version is allowed.
	e.run(decide.KindAll, decide.Payload{Cause: decide.CauseStartup})
	if d, ev := e.decision("pkg:npm/evil@1.0.0"); d.State != rules.Allowed || d.Shadow != rules.Allowed || len(ev) != 1 || ev[0].FromState != "" {
		t.Errorf("no policy: %+v %+v", d, ev)
	}

	doc, err := policy.ParseDocument("starter", starter)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.policies.Apply(ctx, "admin", doc); err != nil {
		t.Fatal(err)
	}
	e.run(decide.KindAll, decide.Payload{Cause: decide.CausePolicy})

	evil, events := e.decision("pkg:npm/evil@1.0.0")
	want := []rules.Match{
		{Rule: "starter/deny-malware", Mode: "enforce", Effect: "deny", Evidence: []string{"MAL-2026-1"}},
		{Rule: "starter/deny-critical", Mode: "monitor", Effect: "deny", Evidence: []string{"MAL-2026-1"}},
	}
	byVersion, err := e.policies.DecisionsByVersions(ctx, []int64{evil.VersionID, -1})
	if err != nil || len(byVersion) != 1 || byVersion[evil.VersionID].ID != evil.ID || !cmp.Equal(want, byVersion[evil.VersionID].Matches) {
		t.Errorf("DecisionsByVersions: %+v (%v), want just %s", byVersion, err, evil.ID)
	}
	if evil.State != rules.Denied || evil.Shadow != rules.Denied || !cmp.Equal(want, evil.Matches) {
		t.Errorf("malware: %+v", evil)
	}
	if len(events) != 2 || events[1].FromState != rules.Allowed || events[1].ToState != rules.Denied || events[1].Cause != decide.CausePolicy {
		t.Errorf("malware history: %+v", events)
	}
	if d, _ := e.decision("pkg:pypi/crit@3.0"); d.State != rules.Allowed || d.Shadow != rules.Denied {
		t.Errorf("critical (monitor): %+v; want allowed with a denied shadow", d)
	}
	if d, _ := e.decision("pkg:npm/%40acme/ok@2.0.0"); d.State != rules.Allowed || d.Shadow != rules.Allowed || len(d.Matches) != 0 {
		t.Errorf("clean, with an admission-only rule: %+v; want allowed", d)
	}

	// Deciding again with nothing changed records nothing.
	e.run(decide.KindVersions, decide.Payload{VersionIDs: []int64{evil.VersionID}, Cause: decide.CauseFindings})
	if _, ev := e.decision("pkg:npm/evil@1.0.0"); len(ev) != 2 {
		t.Errorf("unchanged: %d events, want 2", len(ev))
	}

	// By ID, as the 403 names it.
	byID, _, err := e.policies.Decision(ctx, evil.ID)
	if err != nil || byID.PURL != "pkg:npm/evil@1.0.0" {
		t.Errorf("Decision(%s) = %+v, %v", evil.ID, byID, err)
	}

	if err := e.policies.Delete(ctx, "admin", "starter"); err != nil {
		t.Fatal(err)
	}
	e.run(decide.KindAll, decide.Payload{Cause: decide.CausePolicy})
	if d, ev := e.decision("pkg:npm/evil@1.0.0"); d.State != rules.Allowed || len(ev) != 3 || d.ID != evil.ID {
		t.Errorf("after delete: %+v, %d events; want allowed again, same ID", d, len(ev))
	}
}

// users is a fake ledger.
type users map[string][]ledger.Use

func (u users) PackageUsers(_ context.Context, pkg, version string, _ ledger.Page) ([]ledger.Use, string, error) {
	return u[pkg+"@"+version], "", nil
}

// TestDryRun: a candidate's changes against the policies in force, with
// recent users, and nothing recorded.
func TestDryRun(t *testing.T) {
	e := setup(t, func(ids map[string]int64) advisories {
		return advisories{
			ids["pkg:npm/evil@1.0.0"]: {{ID: "MAL-2026-1", Severity: "critical", Aliases: []string{}}},
			ids["pkg:pypi/crit@3.0"]:  {{ID: "GHSA-c", Severity: "critical", Aliases: []string{}}},
		}
	})
	ctx := t.Context()
	doc, err := policy.ParseDocument("starter", starter)
	if err != nil {
		t.Fatal(err)
	}
	u := users{"pkg:npm/evil@1.0.0": {
		{Project: "team-a/api", LastSeen: t0.Add(-24 * time.Hour)},
		{Project: "old/app", LastSeen: t0.Add(-40 * 24 * time.Hour)},
	}}
	r, err := e.decider.DryRun(ctx, doc, u)
	if err != nil {
		t.Fatal(err)
	}
	if r.Versions != 3 || r.Total != 2 || len(r.Changes) != 2 || r.Truncated {
		t.Fatalf("dry run: %+v", r)
	}
	evil := r.Changes[0]
	if evil.PURL != "pkg:npm/evil@1.0.0" || evil.Before.State != rules.Allowed || evil.After.State != rules.Denied ||
		len(evil.Projects) != 1 || evil.Projects[0] != "team-a/api" {
		t.Errorf("evil: %+v", evil)
	}
	if crit := r.Changes[1]; crit.After.State != rules.Allowed || crit.After.Shadow != rules.Denied || len(crit.Projects) != 0 {
		t.Errorf("crit: %+v", crit)
	}
	if _, err := e.policies.Policy(ctx, "starter"); err == nil {
		t.Error("the dry run applied the policy")
	}

	// In force, the same document changes nothing; the candidate replaces
	// its namesake.
	if _, _, err := e.policies.Apply(ctx, "admin", doc); err != nil {
		t.Fatal(err)
	}
	if r, err := e.decider.DryRun(ctx, doc, u); err != nil || r.Total != 0 {
		t.Errorf("the policy in force, again: %+v, %v", r, err)
	}
	empty, err := policy.ParseDocument("starter", "apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules: []\n")
	if err != nil {
		t.Fatal(err)
	}
	if r, err := e.decider.DryRun(ctx, empty, nil); err != nil || r.Total != 2 || r.Changes[0].After.State != rules.Allowed {
		t.Errorf("replacing it with no rules: %+v, %v", r, err)
	}
}

const approvals = `apiVersion: airlock/v1
kind: Policy
spec:
  rules:
    - name: deny-malware
      when: 'advisories.exists(a, a.id.startsWith("MAL-"))'
      effect: deny
      mode: enforce
    - name: approve-npm
      when: 'pkg.ecosystem == "npm"'
      effect: require
      require: {approval: {group: security}}
      mode: enforce
    - name: watch-pypi
      when: 'pkg.ecosystem == "pypi"'
      effect: require
      require: {approval: {}}
`

// TestPending: an approval rule makes what it matches pending, a deny
// beats it, and snapshots give edges pending versions with the denied
// ones, the rule as a deny so that older edges refuse too.
func TestPending(t *testing.T) {
	e := setup(t, func(ids map[string]int64) advisories {
		return advisories{ids["pkg:npm/evil@1.0.0"]: {{ID: "MAL-2026-1", Severity: "critical", Aliases: []string{}}}}
	})
	ctx := t.Context()
	doc, err := policy.ParseDocument("org", approvals)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.policies.Apply(ctx, "admin", doc); err != nil {
		t.Fatal(err)
	}
	e.run(decide.KindAll, decide.Payload{Cause: decide.CausePolicy})

	ok, _ := e.decision("pkg:npm/%40acme/ok@2.0.0")
	if ok.State != rules.Pending || ok.Shadow != rules.Pending || len(ok.Matches) != 1 || ok.Matches[0].Effect != rules.EffectRequire {
		t.Errorf("npm: %+v; want pending on approve-npm", ok)
	}
	if d, _ := e.decision("pkg:npm/evil@1.0.0"); d.State != rules.Denied || len(d.Matches) != 2 {
		t.Errorf("malware: %+v; want denied, both rules matched", d)
	}
	if d, _ := e.decision("pkg:pypi/crit@3.0"); d.State != rules.Allowed || d.Shadow != rules.Pending {
		t.Errorf("pypi (monitor): %+v; want allowed, shadow pending", d)
	}

	signed, err := e.policies.Snapshot(ctx, snapshot.SchemaV2)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshot.Open(signed.Envelope, e.key.Public().(ed25519.PublicKey)) //nolint:forcetypeassert // Always a PublicKey.
	if err != nil {
		t.Fatal(err)
	}
	denied := snap.Decisions.Denied
	if len(denied) != 2 || denied[0].PURL != "pkg:npm/%40acme/ok@2.0.0" || denied[0].State != rules.Pending || denied[1].State != rules.Denied {
		t.Fatalf("snapshot decisions: %+v", denied)
	}
	if r := denied[0].Reason; r != "pending approval: rule org/approve-npm; decision "+ok.ID+"; approval has been requested: an approver runs airlockctl approve pkg:npm/%40acme/ok@2.0.0, then try again" {
		t.Errorf("pending reason %q", r)
	}
	for _, r := range snap.Policy.Rules {
		if r.ID == "org/approve-npm" && (r.Effect != rules.EffectDeny || r.Approval == nil || r.Approval.Group != "security") {
			t.Errorf("approval rule in the snapshot: %+v; want effect deny with the approval", r)
		}
	}
}

// TestApprovals: a pending version opens one request, with its rules and
// groups; approving it allows it, exempts it in the snapshot and has it
// decided again; denying it denies it; and asking for a version opens a
// request with who asked.
func TestApprovals(t *testing.T) {
	e := setup(t, func(map[string]int64) advisories { return advisories{} })
	h := &hooks{t: t}
	e.policies.OnApprovalChange(h.changed)
	e.policies.OnRedecide(h.redecided)
	doc, err := policy.ParseDocument("org", approvals)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.policies.Apply(t.Context(), "admin", doc); err != nil {
		t.Fatal(err)
	}
	e.run(decide.KindAll, decide.Payload{Cause: decide.CausePolicy})
	e.run(decide.KindAll, decide.Payload{Cause: decide.CausePolicy}) // Again: no second request.
	checkOpened(t, e, h)
	checkApproved(t, e, h)
	checkDenied(t, e)
	checkAsked(t, e, h)
}

// hooks records what the store tells the rest of the control plane.
type hooks struct {
	t        *testing.T
	changes  []policy.ApprovalChange
	redecide []int64
}

func (h *hooks) changed(_ context.Context, _ pgx.Tx, cs []policy.ApprovalChange) error {
	h.changes = append(h.changes, cs...)
	return nil
}

func (h *hooks) redecided(_ context.Context, _ pgx.Tx, ids []int64, cause string) error {
	if cause != decide.CauseApproval {
		h.t.Errorf("redecide cause %q", cause)
	}
	h.redecide = append(h.redecide, ids...)
	return nil
}

const okPURL = "pkg:npm/%40acme/ok@2.0.0"

func checkOpened(t *testing.T, e *env, h *hooks) {
	t.Helper()
	ctx := t.Context()
	open, next, err := e.policies.Approvals(ctx, policy.ApprovalOpen, "", 10)
	// npm/evil is pending too: the approval rule matches it, and there
	// are no advisories for it here.
	if err != nil || next != "" || len(open) != 2 || open[0].Rules[0] != "org/approve-npm" || !cmp.Equal(open[0].Groups, []string{"security"}) {
		t.Fatalf("open requests: %+v %q %v", open, next, err)
	}
	if len(h.changes) != 2 || !h.changes[0].Opened {
		t.Errorf("events: %+v; want two opened", h.changes)
	}
	page, next, err := e.policies.Approvals(ctx, policy.ApprovalOpen, "", 1)
	if err != nil || len(page) != 1 || next == "" {
		t.Fatalf("page 1: %+v %q %v", page, next, err)
	}
	if page2, _, err := e.policies.Approvals(ctx, policy.ApprovalOpen, next, 1); err != nil || len(page2) != 1 || page2[0].ID == page[0].ID {
		t.Errorf("page 2: %+v %v", page2, err)
	}
}

func checkApproved(t *testing.T, e *env, h *hooks) {
	t.Helper()
	ctx := t.Context()
	if _, err := e.policies.DecideApproval(ctx, "admin", policy.ApprovalDecision{PURL: okPURL, Approve: true}); !errors.Is(err, policy.ErrInvalidApproval) {
		t.Errorf("approve without a name: %v", err)
	}
	// A person whose roles approve none of the request's groups is
	// refused, and nothing changes.
	var asked []string
	notMine := func(groups []string) bool { asked = groups; return false }
	if _, err := e.policies.DecideApproval(ctx, "user:mallory", policy.ApprovalDecision{PURL: okPURL, Approve: true, By: "mallory", MayDecide: notMine}); !errors.Is(err, policy.ErrNotApprover) || len(asked) == 0 {
		t.Errorf("not an approver: %v (asked with groups %v)", err, asked)
	}
	if len(h.redecide) != 0 {
		t.Errorf("a refused decision redecided %v", h.redecide)
	}
	got, err := e.policies.DecideApproval(ctx, "admin", policy.ApprovalDecision{
		PURL: okPURL, Approve: true, By: "alice", Reason: "reviewed",
		MayDecide: func(groups []string) bool { return slices.Equal(groups, asked) },
	})
	if err != nil || got.State != policy.ApprovalApproved || got.DecidedBy != "alice" || got.DecidedAt.IsZero() {
		t.Fatalf("approve: %+v %v", got, err)
	}
	if len(h.redecide) != 1 || h.redecide[0] != e.ids[okPURL] || len(h.changes) != 3 || h.changes[2].Opened {
		t.Errorf("after approve: redecide %v, events %+v", h.redecide, h.changes)
	}
	e.run(decide.KindVersions, decide.Payload{VersionIDs: h.redecide, Cause: decide.CauseApproval})
	d, events := e.decision(okPURL)
	if d.State != rules.Allowed || d.Matches[0].Satisfied != rules.SatisfiedApproved || events[len(events)-1].Cause != decide.CauseApproval {
		t.Errorf("approved: %+v %+v", d, events)
	}
	snap := e.snapshot()
	if !cmp.Equal(snap.Exemptions, []snapshot.Exemption{{PURL: okPURL, Approved: true, Reason: "approved by alice: reviewed"}}) {
		t.Errorf("exemptions %+v", snap.Exemptions)
	}
	if _, ok := snap.Decisions.Denial(okPURL); ok {
		t.Error("an approved version is still refused")
	}
}

func checkDenied(t *testing.T, e *env) {
	t.Helper()
	ctx := t.Context()
	if _, err := e.policies.DecideApproval(ctx, "admin", policy.ApprovalDecision{PURL: okPURL, By: "bob"}); !errors.Is(err, policy.ErrInvalidApproval) {
		t.Errorf("deny without a reason: %v", err)
	}
	if _, err := e.policies.DecideApproval(ctx, "admin", policy.ApprovalDecision{PURL: okPURL, By: "bob", Reason: "typosquat"}); err != nil {
		t.Fatal(err)
	}
	e.run(decide.KindVersions, decide.Payload{VersionIDs: []int64{e.ids[okPURL]}, Cause: decide.CauseApproval})
	if d, _ := e.decision(okPURL); d.State != rules.Denied || !d.Matches[0].Rejected {
		t.Errorf("denied: %+v", d)
	}
	if _, err := e.policies.DecideApproval(ctx, "admin", policy.ApprovalDecision{PURL: "pkg:pypi/crit@3.0", Approve: true, By: "a"}); !errors.Is(err, policy.ErrNotFound) {
		t.Errorf("approve without a request: %v", err)
	}
}

func checkAsked(t *testing.T, e *env, h *hooks) {
	t.Helper()
	ctx := t.Context()
	const crit = "pkg:pypi/crit@3.0"
	asked, err := e.policies.RequestApproval(ctx, "admin", policy.Ask{VersionID: e.ids[crit], PURL: crit, By: "carol", Reason: "urgent fix"})
	if err != nil || asked.State != policy.ApprovalOpen || asked.RequestedBy != "carol" || len(asked.Rules) != 0 {
		t.Fatalf("ask: %+v %v", asked, err)
	}
	again, err := e.policies.RequestApproval(ctx, "admin", policy.Ask{VersionID: e.ids[crit], PURL: crit, By: "dave", Reason: "me too"})
	if err != nil || again.ID != asked.ID || again.RequestedBy != "dave" || len(h.changes) != 5 {
		t.Errorf("ask again: %+v %v; %d events, want 5 (one opened by asking)", again, err, len(h.changes))
	}
	if byID, err := e.policies.Approval(ctx, asked.ID); err != nil || byID.PURL != crit {
		t.Errorf("by ID: %+v %v", byID, err)
	}
}

func (e *env) snapshot() snapshot.Snapshot {
	e.t.Helper()
	signed, err := e.policies.Snapshot(e.t.Context(), snapshot.SchemaV2)
	if err != nil {
		e.t.Fatal(err)
	}
	snap, err := snapshot.Open(signed.Envelope, e.key.Public().(ed25519.PublicKey)) //nolint:forcetypeassert // Always a PublicKey.
	if err != nil {
		e.t.Fatal(err)
	}
	return snap
}

// TestWaivers: a waiver lifts the rules it names for what it covers, a
// version or a whole package, until it is revoked or expires; expiry is
// warned of once, and ends it, restoring the state the policy gives.
func TestWaivers(t *testing.T) {
	e := setup(t, func(ids map[string]int64) advisories {
		return advisories{ids["pkg:npm/evil@1.0.0"]: {{ID: "MAL-2026-1", Severity: "critical", Aliases: []string{}}}}
	})
	w := &waiverEnv{env: e}
	e.policies.OnWaiverChange(w.changed)
	e.policies.OnRedecide(w.redecided)
	doc, err := policy.ParseDocument("org", starter)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.policies.Apply(t.Context(), "admin", doc); err != nil {
		t.Fatal(err)
	}
	e.run(decide.KindAll, decide.Payload{Cause: decide.CausePolicy})
	checkBadWaivers(t, e)
	id := checkVersionWaiver(t, w)
	checkExpiry(t, w, id)
	checkPackageWaiver(t, w)
	want := []string{policy.EventWaiverAdded, policy.EventWaiverExpiring, policy.EventWaiverExpired, policy.EventWaiverAdded, policy.EventWaiverRevoked}
	var got []string
	for _, c := range w.changes {
		got = append(got, c.Event)
	}
	if !cmp.Equal(got, want) || len(w.causes) != 4 {
		t.Errorf("events %v (causes %v); want %v and 4 causes", got, w.causes, want)
	}
}

const evilPURL = "pkg:npm/evil@1.0.0"

// waiverEnv records what the store tells the rest of the control plane,
// and decides as the queue would once a change commits.
type waiverEnv struct {
	*env
	changes []policy.WaiverChange
	causes  []string
	queued  []decide.Payload
}

func (w *waiverEnv) changed(_ context.Context, _ pgx.Tx, cs []policy.WaiverChange) error {
	w.changes = append(w.changes, cs...)
	return nil
}

func (w *waiverEnv) redecided(_ context.Context, _ pgx.Tx, ids []int64, cause string) error {
	w.causes = append(w.causes, cause)
	w.queued = append(w.queued, decide.Payload{VersionIDs: ids, Cause: cause})
	return nil
}

// evil runs the decide jobs queued and returns evil's decision.
func (w *waiverEnv) evil() (policy.Decision, []policy.DecisionEvent) {
	for _, p := range w.queued {
		w.run(decide.KindVersions, p)
	}
	w.queued = nil
	return w.decision(evilPURL)
}

func (w *waiverEnv) last() string { return w.changes[len(w.changes)-1].Event }

func checkBadWaivers(t *testing.T, e *env) {
	t.Helper()
	for _, bad := range []policy.NewWaiver{
		{PURL: evilPURL, Rules: []string{"org/no-such-rule"}, Reason: "r", By: "a", ExpiresAt: t0.Add(time.Hour)},
		{PURL: evilPURL, Rules: []string{"org/deny-malware"}, Reason: "r", By: "a", ExpiresAt: t0.Add(-time.Hour)},
		{PURL: evilPURL, Rules: []string{"org/deny-malware"}, Reason: "r", By: "a", ExpiresAt: t0.Add(400 * 24 * time.Hour)},
		{PURL: evilPURL, Rules: []string{"org/deny-malware"}, By: "a", ExpiresAt: t0.Add(time.Hour)},
		{PURL: evilPURL, Reason: "r", By: "a", ExpiresAt: t0.Add(time.Hour)},
	} {
		if _, err := e.policies.AddWaiver(t.Context(), "admin", bad); !errors.Is(err, policy.ErrInvalidWaiver) {
			t.Errorf("AddWaiver(%+v) = %v; want ErrInvalidWaiver", bad, err)
		}
	}
}

// checkVersionWaiver adds a waiver of the malware rule for evil, which
// expires in 3 days, and returns its ID.
func checkVersionWaiver(t *testing.T, w *waiverEnv) string {
	t.Helper()
	wv, err := w.policies.AddWaiver(t.Context(), "admin", policy.NewWaiver{
		PURL: evilPURL, Rules: []string{"org/deny-malware"}, Reason: "false positive", By: "alice", ExpiresAt: t0.Add(72 * time.Hour),
	})
	if err != nil || wv.State != policy.WaiverActive {
		t.Fatalf("add: %+v %v", wv, err)
	}
	if d, _ := w.evil(); d.State != rules.Allowed || d.Shadow != rules.Denied || d.Matches[0].Satisfied != rules.SatisfiedWaived {
		t.Errorf("waived: %+v; want allowed, the malware match waived, the monitor rule still shadowing", d)
	}
	if ex := w.snapshot().Exemptions; !cmp.Equal(ex, []snapshot.Exemption{{PURL: evilPURL, Waived: []string{"org/deny-malware"}, Reason: "waiver " + wv.ID}}) {
		t.Errorf("exemptions %+v", ex)
	}
	return wv.ID
}

// checkExpiry: within a week of expiry, warned once; at expiry, denied
// again.
func checkExpiry(t *testing.T, w *waiverEnv, id string) {
	t.Helper()
	ctx := t.Context()
	if n, err := w.policies.SweepWaivers(ctx); err != nil || n != 1 || w.last() != policy.EventWaiverExpiring {
		t.Errorf("sweep: %d %v %+v; want waiver.expiring", n, err, w.changes)
	}
	if n, _ := w.policies.SweepWaivers(ctx); n != 0 {
		t.Errorf("second sweep: %d changes; want none", n)
	}
	w.clk.Advance(73 * time.Hour)
	if n, err := w.policies.SweepWaivers(ctx); err != nil || n != 1 || w.last() != policy.EventWaiverExpired {
		t.Fatalf("sweep at expiry: %d %v %+v", n, err, w.changes)
	}
	if d, events := w.evil(); d.State != rules.Denied || events[len(events)-1].Cause != "waiver "+id+" expired" {
		t.Errorf("after expiry: %+v %+v", d, events[len(events)-1])
	}
	if got, _ := w.policies.Waiver(ctx, id); got.State != policy.WaiverExpired {
		t.Errorf("expired waiver: %+v", got)
	}
	if _, err := w.policies.RevokeWaiver(ctx, "admin", id, "bob"); !errors.Is(err, policy.ErrInvalidWaiver) {
		t.Errorf("revoke an expired waiver: %v", err)
	}
}

// checkPackageWaiver: a package waiver covers every version; revoking it
// ends it.
func checkPackageWaiver(t *testing.T, w *waiverEnv) {
	t.Helper()
	ctx := t.Context()
	pw, err := w.policies.AddWaiver(ctx, "admin", policy.NewWaiver{
		PURL: "pkg:npm/evil", Rules: []string{"org/deny-malware"}, Reason: "vendored fork", By: "alice", ExpiresAt: w.clk.Now().Add(30 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := w.evil(); d.State != rules.Allowed {
		t.Errorf("package waiver: %+v", d)
	}
	if active, _ := w.policies.Waivers(ctx, false); len(active) != 1 || active[0].ID != pw.ID {
		t.Errorf("active waivers: %+v", active)
	}
	if all, _ := w.policies.Waivers(ctx, true); len(all) != 2 {
		t.Errorf("all waivers: %+v", all)
	}
	if got, err := w.policies.RevokeWaiver(ctx, "admin", pw.ID, "bob"); err != nil || got.State != policy.WaiverRevoked || got.RevokedBy != "bob" {
		t.Fatalf("revoke: %+v %v", got, err)
	}
	if d, _ := w.evil(); d.State != rules.Denied {
		t.Errorf("after revoke: %+v", d)
	}
}
