package snapshot_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/shared/affected"
	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

func key(t *testing.T, seed byte) ed25519.PrivateKey {
	t.Helper()
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) } //nolint:forcetypeassert // Always a PublicKey.

func sample() snapshot.Snapshot {
	return snapshot.Snapshot{
		Schema: snapshot.Schema, Revision: 7, IssuedAt: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC),
		Identity: snapshot.Identity{Mode: snapshot.ModeAsserted, RequireRegisteredProject: true, RegisteredProjects: []string{"team-a/api", "team-b/web"}},
	}
}

func TestSignOpen(t *testing.T) {
	t.Parallel()
	k := key(t, 1)
	env, err := snapshot.Sign(sample(), k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := snapshot.Open(env, pub(k))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(sample(), got); diff != "" {
		t.Errorf("round trip (-want +got):\n%s", diff)
	}
	if !got.Identity.Registered("team-b/web") || got.Identity.Registered("team-a/apu") {
		t.Error("Registered is wrong")
	}

	// An empty list is [] on the wire, not null.
	empty := sample()
	empty.Identity.RegisteredProjects = nil
	env2, _ := snapshot.Sign(empty, k)
	if !bytes.Contains(env2, []byte(`registered_projects":[]`)) {
		t.Errorf("empty list encoded as %s", env2)
	}
}

func TestOpenRejects(t *testing.T) {
	t.Parallel()
	k := key(t, 1)
	env, _ := snapshot.Sign(sample(), k)
	var e snapshot.Envelope
	if err := json.Unmarshal(env, &e); err != nil {
		t.Fatal(err)
	}
	reencode := func(f func(*snapshot.Envelope)) []byte {
		c := e
		f(&c)
		b, _ := json.Marshal(c)
		return b
	}
	unsorted := sample()
	unsorted.Identity.RegisteredProjects = []string{"z", "a"}
	unsortedEnv, _ := snapshot.Sign(unsorted, k)
	future := sample()
	future.Schema = "airlock.snapshot/v3"
	futureEnv, _ := snapshot.Sign(future, k)

	for name, tc := range map[string]struct {
		env  []byte
		want error
	}{
		"not JSON":  {[]byte("nope"), snapshot.ErrMalformed},
		"other key": {mustSign(t, sample(), key(t, 2)), snapshot.ErrBadKey},
		"tampered": {reencode(func(c *snapshot.Envelope) {
			c.Snapshot = bytes.Replace(c.Snapshot, []byte(`"revision":7`), []byte(`"revision":8`), 1)
		}), snapshot.ErrSignature},
		"unsigned":      {reencode(func(c *snapshot.Envelope) { c.Signature = "" }), snapshot.ErrMalformed},
		"bad base64":    {reencode(func(c *snapshot.Envelope) { c.Signature = "ed25519:!!" }), snapshot.ErrMalformed},
		"other schema":  {futureEnv, snapshot.ErrSchema},
		"unsorted list": {unsortedEnv, snapshot.ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := snapshot.Open(tc.env, pub(k)); !errors.Is(err, tc.want) {
				t.Errorf("Open: %v, want %v", err, tc.want)
			}
		})
	}
}

func mustSign(t *testing.T, s snapshot.Snapshot, k ed25519.PrivateKey) []byte {
	t.Helper()
	b, err := snapshot.Sign(s, k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeyFiles(t *testing.T) {
	t.Parallel()
	k := key(t, 3)
	private, public, err := snapshot.EncodeKeys(k)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	kp, pp := filepath.Join(dir, "k.pem"), filepath.Join(dir, "p.pem")
	if err := os.WriteFile(kp, private, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pp, public, 0o600); err != nil {
		t.Fatal(err)
	}
	gotK, err := snapshot.LoadPrivateKey(kp)
	if err != nil || !gotK.Equal(k) {
		t.Errorf("private key: %v", err)
	}
	gotP, err := snapshot.LoadPublicKey(pp)
	if err != nil || !gotP.Equal(pub(k)) {
		t.Errorf("public key: %v", err)
	}
	if _, err := snapshot.LoadPrivateKey(pp); err == nil {
		t.Error("a public key loaded as a private key")
	}
	if _, err := snapshot.LoadPublicKey(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file loaded")
	}
}

func FuzzOpen(f *testing.F) {
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	good, _ := snapshot.Sign(sample(), k)
	f.Add(good)
	f.Add([]byte(`{"snapshot":{},"key_id":"","signature":"ed25519:"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := snapshot.Open(b, pub(k))
		if err == nil && s.Schema != snapshot.SchemaV1 && s.Schema != snapshot.SchemaV2 {
			t.Errorf("opened a snapshot of schema %q", s.Schema)
		}
	})
}

func v2sample() snapshot.Snapshot {
	s := sample()
	s.Policy = &snapshot.Policy{FailMode: "closed", Rules: []rules.Rule{{ID: "p/r", Effect: "deny", Mode: "enforce", Stages: []string{"admission"}}}}
	s.Decisions = &snapshot.Decisions{Denied: []snapshot.Denied{
		{PURL: "pkg:npm/a@1.0.0", ID: "d_1", Reason: "r1"}, {PURL: "pkg:npm/b@2.0.0", ID: "d_2", Reason: "r2"},
	}}
	s.Cooldown = &snapshot.Cooldown{Ecosystems: map[string]rules.Duration{"npm": rules.Duration(72 * time.Hour)}}
	s.Advisories = &snapshot.PartRef{Digest: "ab", Size: 2}
	return s
}

func TestV2(t *testing.T) {
	t.Parallel()
	k := key(t, 1)
	env, err := snapshot.Sign(v2sample(), k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := snapshot.Open(env, pub(k))
	if err != nil {
		t.Fatal(err)
	}
	if d := cmp.Diff(v2sample(), got); d != "" {
		t.Errorf("v2 round trip (-want +got):\n%s", d)
	}
	if d, ok := got.Decisions.Denial("pkg:npm/b@2.0.0"); !ok || d.ID != "d_2" {
		t.Errorf("Denial(b) = %+v, %v", d, ok)
	}
	if _, ok := got.Decisions.Denial("pkg:npm/c@1.0.0"); ok {
		t.Error("Denial(c) found")
	}
	if _, ok := (*snapshot.Decisions)(nil).Denial("x"); ok {
		t.Error("nil Decisions found a denial")
	}

	// A v1 snapshot is the identity part only, whatever it carries.
	v1 := v2sample().V1()
	if v1.Schema != snapshot.SchemaV1 || v1.Policy != nil || v1.Revision != 7 || len(v1.Identity.RegisteredProjects) != 2 {
		t.Errorf("V1() = %+v", v1)
	}
	odd := v2sample()
	odd.Schema = snapshot.SchemaV1
	env, _ = snapshot.Sign(odd, k)
	if got, err := snapshot.Open(env, pub(k)); err != nil || got.Policy != nil || got.Decisions != nil {
		t.Errorf("v1 with policy fields: %+v, %v; want them dropped", got, err)
	}

	unsorted := v2sample()
	unsorted.Decisions.Denied[0], unsorted.Decisions.Denied[1] = unsorted.Decisions.Denied[1], unsorted.Decisions.Denied[0]
	env, _ = snapshot.Sign(unsorted, k)
	if _, err := snapshot.Open(env, pub(k)); !errors.Is(err, snapshot.ErrMalformed) {
		t.Errorf("unsorted denials: %v; want ErrMalformed", err)
	}
}

func TestAdvisoryIndex(t *testing.T) {
	t.Parallel()
	x := &snapshot.AdvisoryIndex{Schema: snapshot.AdvisorySchema, Packages: map[string][]snapshot.IndexedAdvisory{
		"pkg:npm/evil": {{ID: "MAL-1", Severity: "critical", Package: affected.Package{Ranges: [][]affected.Event{{{Introduced: "0"}}}}}},
		"pkg:golang/example.com/m": {{
			ID: "GO-1", Aliases: []string{"CVE-1"}, Severity: "high", CVSS: 7.5,
			Package: affected.Package{Ranges: [][]affected.Event{{{Introduced: "1.2.0"}, {Fixed: "1.3.0"}}}},
		}},
	}}
	if got := x.Advisories("pkg:npm/evil", "9.9.9"); len(got) != 1 || got[0].ID != "MAL-1" || got[0].Aliases == nil {
		t.Errorf("evil: %+v", got)
	}
	for v, n := range map[string]int{"v1.1.9": 0, "v1.2.0": 1, "v1.2.9": 1, "v1.3.0": 0} {
		if got := x.Advisories("pkg:golang/example.com/m", v); len(got) != n {
			t.Errorf("go %s: %+v; want %d", v, got, n)
		}
	}
	if got := x.Advisories("pkg:npm/fine", "1.0.0"); got != nil {
		t.Errorf("fine: %+v", got)
	}
	if got := (*snapshot.AdvisoryIndex)(nil).Advisories("pkg:npm/evil", "1"); got != nil {
		t.Errorf("nil index: %+v", got)
	}
}

func TestExempt(t *testing.T) {
	t.Parallel()
	s := sample()
	s.Exemptions = []snapshot.Exemption{
		{PURL: "pkg:npm/a", Waived: []string{"p/x"}},
		{PURL: "pkg:npm/a@1.0.0", Approved: true, Waived: []string{"p/y"}},
		{PURL: "pkg:npm/b@1.0.0", Approved: true},
	}
	if got := s.Exempt("pkg:npm/a", "1.0.0"); !got.Approved || !cmp.Equal(got.Waived, []string{"p/x", "p/y"}) {
		t.Errorf("a@1.0.0: %+v", got)
	}
	if got := s.Exempt("pkg:npm/a", "2.0.0"); got.Approved || !cmp.Equal(got.Waived, []string{"p/x"}) {
		t.Errorf("a@2.0.0: %+v; want the package waiver only", got)
	}
	if got := s.Exempt("pkg:npm/c", "1.0.0"); !got.Empty() {
		t.Errorf("c: %+v", got)
	}
	s.Exemptions[0], s.Exemptions[2] = s.Exemptions[2], s.Exemptions[0]
	env, err := snapshot.Sign(s, key(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshot.Open(env, pub(key(t, 1))); !errors.Is(err, snapshot.ErrMalformed) {
		t.Errorf("unsorted exemptions: %v", err)
	}
}
