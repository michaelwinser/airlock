//go:build integration

package store_test

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	auditq "github.com/michaelwinser/airlock/internal/cp/audit/query"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"

	"github.com/michaelwinser/airlock/internal/shared/id"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

func TestObserve(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, id.NewULID(clk))
	ctx := t.Context()

	a1 := shared.Identity{Project: "team-a/api", Build: "build-1"}
	a2 := shared.Identity{Project: "team-a/api", Build: "build-2"}
	a := shared.Identity{Project: "team-a/api"}
	got, err := s.Observe(ctx, []shared.Identity{a1, a2, a, a1})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[a1].ProjectID != got[a].ProjectID || got[a2].ProjectID != got[a].ProjectID ||
		got[a1].BuildID == "" || got[a1].BuildID == got[a2].BuildID || got[a].BuildID != "" {
		t.Errorf("observed %+v", got)
	}
	// Observing again returns the same rows.
	again, err := s.Observe(ctx, []shared.Identity{a1})
	if err != nil || again[a1] != got[a1] {
		t.Errorf("observed again %+v (%v), want %+v", again[a1], err, got[a1])
	}
	// An observed project is listed but not registered; registering it
	// keeps its ID and is audited as a registration.
	p, err := s.ProjectByPath(ctx, "team-a/api")
	if err != nil || p.RegisteredAt != nil || p.ID != got[a].ProjectID {
		t.Fatalf("observed project %+v (%v)", p, err)
	}
	clk.Advance(time.Hour)
	reg, err := s.CreateProject(ctx, "admin", "team-a/api")
	if err != nil || reg.ID != p.ID || reg.RegisteredAt == nil || !reg.CreatedAt.Equal(p.CreatedAt) {
		t.Errorf("registered %+v (%v), want ID %s registered now", reg, err, p.ID)
	}
	if _, err := s.CreateProject(ctx, "admin", "team-a/api"); !errors.Is(err, identity.ErrExists) {
		t.Errorf("second registration: %v, want ErrExists", err)
	}
	entries, _ := auditq.New(pool).Entries(ctx, "project:team-a/api")
	if len(entries) != 1 || entries[0].Action != "project.register" {
		t.Errorf("audit %+v, want one project.register", entries)
	}

	// Invalid identities are refused, whatever else is in the batch.
	for _, bad := range []shared.Identity{{Project: "Bad"}, {Project: "a", Build: "x y"}, {}} {
		if _, err := s.Observe(ctx, []shared.Identity{a, bad}); !errors.Is(err, identity.ErrInvalid) {
			t.Errorf("Observe(%+v): %v, want ErrInvalid", bad, err)
		}
	}
}

// TestObserveConcurrent: many writers observing the same new identities
// at once all get the same IDs (insert-or-select races).
func TestObserveConcurrent(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, id.NewULID(clk))
	ids := []shared.Identity{{Project: "race/p", Build: "b1"}, {Project: "race/p", Build: "b2"}}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		seen = map[identity.Observed]bool{}
	)
	for range 16 {
		wg.Go(func() {
			got, err := s.Observe(t.Context(), ids)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, o := range got {
				seen[o] = true
			}
		})
	}
	wg.Wait()
	if len(seen) != 2 {
		t.Errorf("%d distinct results, want 2: %v", len(seen), seen)
	}
}

func TestEdges(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, id.NewULID(clk))
	ctx := t.Context()

	e, err := s.CreateEdge(ctx, "admin", "edge-us-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateEdge(ctx, "admin", "edge-us-1"); !errors.Is(err, identity.ErrExists) {
		t.Errorf("duplicate edge: %v, want ErrExists", err)
	}
	for _, bad := range []string{"", "Edge", "1edge", "edge_1", "edge/1", strings.Repeat("a", 64)} {
		if _, err := s.CreateEdge(ctx, "admin", bad); !errors.Is(err, identity.ErrInvalid) {
			t.Errorf("CreateEdge(%q): %v, want ErrInvalid", bad, err)
		}
	}
	if _, err := s.IssueEdgeToken(ctx, "admin", "edge-nope"); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("token for unknown edge: %v, want ErrNotFound", err)
	}

	testTokens(t, pool, s, e)
}

// testTokens: tokens for edge-us-1 authenticate, are stored hashed and
// are never audited.
func testTokens(t *testing.T, pool *pgxpool.Pool, s *store.Store, e identity.Edge) {
	t.Helper()
	ctx := t.Context()
	t1, err := s.IssueEdgeToken(ctx, "admin", "edge-us-1")
	if err != nil {
		t.Fatal(err)
	}
	t2, err := s.IssueEdgeToken(ctx, "admin", "edge-us-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(t1.Secret.Reveal(), identity.EdgeTokenPrefix) || len(t1.Secret.Reveal()) < 40 || t1.Secret.Reveal() == t2.Secret.Reveal() {
		t.Errorf("tokens %q %q", t1.Secret.Reveal(), t2.Secret.Reveal())
	}
	// Both tokens authenticate, so an edge can rotate without downtime.
	for _, tok := range []identity.Token{t1, t2} {
		got, err := s.AuthenticateEdge(ctx, tok.Secret.Reveal())
		if err != nil || got.ID != e.ID || got.LastUsedAt == nil {
			t.Errorf("authenticate: %+v (%v)", got, err)
		}
	}
	for _, bad := range []string{"", "alk_edge_", t1.Secret.Reveal() + "x", "Bearer " + t1.Secret.Reveal()} {
		if _, err := s.AuthenticateEdge(ctx, bad); !errors.Is(err, identity.ErrUnauthenticated) {
			t.Errorf("AuthenticateEdge(%q): %v, want ErrUnauthenticated", bad, err)
		}
	}

	// The secret is stored only as a hash and never audited.
	var stored int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM identity.tokens WHERE length(hash) <> 32 OR position(convert_to('alk_edge', 'UTF8') in hash) > 0").Scan(&stored); err != nil || stored != 0 {
		t.Errorf("tokens not stored as SHA-256 hashes: %d (%v)", stored, err)
	}
	entries, _ := auditq.New(pool).Entries(ctx, "edge:edge-us-1")
	if len(entries) != 3 {
		t.Errorf("%d audit entries, want create and two issues", len(entries))
	}
	for _, en := range entries {
		if strings.Contains(string(en.After), t1.Secret.Reveal()[len(identity.EdgeTokenPrefix):]) {
			t.Errorf("audit entry %s contains the secret", en.Action)
		}
	}

	edges, err := s.Edges(ctx, "", 10)
	if err != nil || len(edges) != 1 || edges[0].Name != "edge-us-1" || edges[0].LastUsedAt == nil {
		t.Errorf("edges %+v (%v)", edges, err)
	}
}
