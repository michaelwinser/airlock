//go:build integration

package store_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	identitystore "github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

const v2policy = `apiVersion: airlock/v1
kind: Policy
spec:
  failMode: open
  rules:
    - {name: malware, effect: deny, mode: enforce, when: 'advisories.exists(a, a.id.startsWith("MAL-"))'}
    - {name: cooldown, effect: require, require: {age: 3d}, mode: enforce, when: 'pkg.ecosystem != "golang"'}
    - {name: cooldown-npm, effect: require, require: {age: 7d}, mode: enforce, when: 'pkg.ecosystem == "npm"'}
    - {name: watch, effect: require, require: {age: 30d}, mode: monitor}
`

func TestSnapshotV2(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, identitystore.New(pool, clk, id.NewULID(clk)), id.NewULID(clk), key(1))
	ctx := t.Context()

	// No policy: v2 says so, and denies nothing.
	empty, err := s.Snapshot(ctx, snapshot.SchemaV2)
	if err != nil {
		t.Fatal(err)
	}
	snap := open(t, empty, key(1))
	if empty.Schema != snapshot.SchemaV2 || snap.Schema != snapshot.SchemaV2 || snap.Policy != nil || snap.Cooldown != nil ||
		snap.Decisions == nil || len(snap.Decisions.Denied) != 0 || snap.Advisories != nil {
		t.Errorf("no policy: %+v", snap)
	}

	doc, err := policy.ParseDocument("org", v2policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Apply(ctx, "admin", doc); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Record(ctx, []policy.Verdict{
		{VersionID: 2, PURL: "pkg:npm/z@1.0.0", Outcome: rules.Outcome{State: rules.Denied, Shadow: rules.Denied, Matches: []rules.Match{{Rule: "org/malware", Mode: "enforce", Effect: "deny", Evidence: []string{"MAL-1"}}}}},
		{VersionID: 1, PURL: "pkg:npm/a@1.0.0", Outcome: rules.Outcome{State: rules.Denied, Shadow: rules.Denied, Matches: []rules.Match{{Rule: "org/malware", Mode: "enforce", Effect: "deny", Evidence: []string{"MAL-2"}}}}},
		{VersionID: 3, PURL: "pkg:npm/ok@1.0.0", Outcome: rules.Outcome{State: rules.Allowed, Shadow: rules.Allowed}},
	}, "test"); err != nil {
		t.Fatal(err)
	}
	index := []byte(`{"schema":"airlock.advisories/v1","packages":{}}`)
	digest, isNew, err := s.PutAdvisoryIndex(ctx, index)
	if err != nil || !isNew {
		t.Fatalf("PutAdvisoryIndex = %s, %v, %v", digest, isNew, err)
	}
	if again, isNew, _ := s.PutAdvisoryIndex(ctx, index); again != digest || isNew {
		t.Errorf("same index again: %s %v; want unchanged", again, isNew)
	}

	clk.Advance(time.Minute)
	v2, err := s.Snapshot(ctx, snapshot.SchemaV2)
	if err != nil {
		t.Fatal(err)
	}
	if v2.Revision != empty.Revision+1 {
		t.Errorf("revision %d, want %d", v2.Revision, empty.Revision+1)
	}
	checkV2(t, s, open(t, v2, key(1)), digest, len(index))

	// The same revision, v1: identity only, its own envelope.
	v1, err := s.Snapshot(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	old := open(t, v1, key(1))
	if v1.Revision != v2.Revision || v1.Schema != snapshot.SchemaV1 || old.Schema != snapshot.SchemaV1 || old.Policy != nil || bytes.Equal(v1.Envelope, v2.Envelope) {
		t.Errorf("v1 form: %+v (%s)", old, v1.Schema)
	}

	gz, err := s.Part(ctx, digest)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := io.ReadAll(zr); !bytes.Equal(body, index) {
		t.Errorf("part %q", body)
	}
}

func checkV2(t *testing.T, s *store.Store, snap snapshot.Snapshot, digest string, size int) {
	t.Helper()
	if snap.Policy == nil || snap.Policy.FailMode != "open" || len(snap.Policy.Rules) != 4 {
		t.Errorf("policy: %+v", snap.Policy)
	}
	day := rules.Duration(24 * time.Hour)
	wantCool := map[string]rules.Duration{"npm": 7 * day, "pypi": 3 * day, "cargo": 3 * day, "gem": 3 * day}
	if d := cmp.Diff(wantCool, snap.Cooldown.Ecosystems); d != "" {
		t.Errorf("cooldown (-want +got):\n%s", d)
	}
	denied := snap.Decisions.Denied
	if len(denied) != 2 || denied[0].PURL != "pkg:npm/a@1.0.0" || denied[1].PURL != "pkg:npm/z@1.0.0" {
		t.Fatalf("denied: %+v", denied)
	}
	d, _, _ := s.DecisionFor(t.Context(), "pkg:npm/a@1.0.0")
	if want := "denied by policy: rule org/malware (MAL-2); decision " + d.ID + "; details: airlockctl why pkg:npm/a@1.0.0"; denied[0].Reason != want || denied[0].ID != d.ID {
		t.Errorf("reason %q\nwant   %q", denied[0].Reason, want)
	}
	if snap.Advisories == nil || snap.Advisories.Digest != digest || snap.Advisories.Size != int64(size) {
		t.Errorf("advisories: %+v", snap.Advisories)
	}
}
