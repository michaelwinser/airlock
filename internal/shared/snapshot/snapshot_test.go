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
	future.Schema = "airlock.snapshot/v2"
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
		if err == nil && s.Schema != snapshot.Schema {
			t.Errorf("opened a snapshot of schema %q", s.Schema)
		}
	})
}
