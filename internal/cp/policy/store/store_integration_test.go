//go:build integration

package store_test

import (
	"bytes"
	"crypto/ed25519"
	"sync"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	identitystore "github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func key(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func open(t *testing.T, s policy.Signed, k ed25519.PrivateKey) snapshot.Snapshot {
	t.Helper()
	snap, err := snapshot.Open(s.Envelope, k.Public().(ed25519.PublicKey)) //nolint:forcetypeassert // Always a PublicKey.
	if err != nil {
		t.Fatal(err)
	}
	if snap.Revision != s.Revision {
		t.Errorf("envelope revision %d, served as %d", snap.Revision, s.Revision)
	}
	return snap
}

func TestSnapshot(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	ids := identitystore.New(pool, clk, id.NewULID(clk))
	s := store.New(pool, clk, ids, id.NewULID(clk), key(1))
	ctx := t.Context()
	get := func() policy.Signed {
		t.Helper()
		got, err := s.Snapshot(ctx, snapshot.SchemaV1)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	first := get()
	snap := open(t, first, key(1))
	if first.Revision != 1 || snap.Identity.Mode != snapshot.ModeAsserted || snap.Identity.RequireRegisteredProject ||
		len(snap.Identity.RegisteredProjects) != 0 || !snap.IssuedAt.Equal(t0) {
		t.Errorf("first snapshot %+v", snap)
	}
	if again := get(); again.Revision != 1 || !bytes.Equal(again.Envelope, first.Envelope) {
		t.Errorf("unchanged content issued revision %d", again.Revision)
	}

	// A registration, then the setting: a revision each.
	if _, err := ids.CreateProject(ctx, "admin", "team-a/api"); err != nil {
		t.Fatal(err)
	}
	if snap := open(t, get(), key(1)); snap.Revision != 2 || !snap.Identity.Registered("team-a/api") {
		t.Errorf("after registering: %+v", snap)
	}
	on := true
	if _, err := ids.UpdateSettings(ctx, "admin", identity.SettingsUpdate{RequireRegisteredProject: &on}); err != nil {
		t.Fatal(err)
	}
	if snap := open(t, get(), key(1)); snap.Revision != 3 || !snap.Identity.RequireRegisteredProject {
		t.Errorf("after the setting: %+v", snap)
	}

	// A new key: the same content is reissued, signed with it.
	rotated := store.New(pool, clk, ids, id.NewULID(clk), key(2))
	got, err := rotated.Snapshot(ctx, snapshot.SchemaV1)
	if err != nil {
		t.Fatal(err)
	}
	if snap := open(t, got, key(2)); snap.Revision != 4 || !snap.Identity.RequireRegisteredProject {
		t.Errorf("after rotating the key: %+v", snap)
	}
}

// TestSnapshotConcurrent: replicas racing to issue a change issue one
// revision.
func TestSnapshotConcurrent(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	ids := identitystore.New(pool, clk, id.NewULID(clk))
	if _, err := ids.CreateProject(t.Context(), "admin", "team-a/api"); err != nil {
		t.Fatal(err)
	}
	const n = 8
	revs := make([]int64, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		s := store.New(pool, clk, ids, id.NewULID(clk), key(1)) // a replica each
		wg.Go(func() {
			got, err := s.Snapshot(t.Context(), snapshot.SchemaV2)
			revs[i], errs[i] = got.Revision, err
		})
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil || revs[i] != 1 {
			t.Errorf("replica %d: revision %d (%v), want 1", i, revs[i], errs[i])
		}
	}
}
