//go:build integration

package store_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
)

// TestDeclare: declared parts are idempotent, and a build's components
// are what it fetched and what it declared, each marked (ADR-0016).
func TestDeclare(t *testing.T) {
	s, pool, edge, gen := newStore(t)
	ctx := t.Context()
	// b1 fetches lodash 4.17.21 and declares it, and left-pad, which a
	// warm client cache served.
	fetched := artifact(gen, "team-a/api~b1", t0)
	if _, err := s.Ingest(ctx, edge, []ledger.Event{fetched}); err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("0f", 32)
	part := func(n int, cs ...ledger.DeclaredComponent) ledger.DeclaredPart {
		return ledger.DeclaredPart{
			ID: gen.New(), At: t0.Add(time.Minute), Identity: "team-a/api~b1", File: "package-lock.json", SHA256: sha,
			Ecosystem: "npm", Bytes: 1234, Part: n, Parts: 2, Components: cs,
		}
	}
	p1 := part(1, ledger.DeclaredComponent{Package: "pkg:npm/lodash", Version: "4.17.21", Scope: "runtime"})
	p2 := part(2, ledger.DeclaredComponent{Package: "pkg:npm/left-pad", Version: "1.3.0", Scope: "development"})
	bad := part(3)
	res, err := s.Declare(ctx, []ledger.DeclaredPart{p1, p2, bad})
	if err != nil || res.Accepted != 2 || len(res.Rejected) != 1 || res.Rejected[0].ID != bad.ID {
		t.Fatalf("declare: %+v, %v", res, err)
	}
	again := p1
	again.ID = gen.New() // A new event for the same part: the edge resent the file.
	if res, err := s.Declare(ctx, []ledger.DeclaredPart{p1, again}); err != nil || res.Duplicates != 2 || res.Accepted != 0 {
		t.Errorf("redeclare: %+v, %v", res, err)
	}

	b := buildNamed(t, s, pool, "b1")
	want := []ledger.Component{
		{Package: "pkg:npm/left-pad", Version: "1.3.0", FirstAt: t0.Add(time.Minute), Declared: true, Scopes: []string{"development"}},
		{Package: "pkg:npm/lodash", Version: "4.17.21", FirstAt: t0, Observed: true, Declared: true, Scopes: []string{"runtime"}},
	}
	if diff := cmp.Diff(want, b.Components, cmpopts.IgnoreFields(ledger.Component{}, "VersionID")); diff != "" {
		t.Errorf("components (-want +got):\n%s", diff)
	}
	if len(b.Declared) != 1 || b.Declared[0].PartsReceived != 2 || b.Declared[0].Parts != 2 || b.Declared[0].File != "package-lock.json" {
		t.Errorf("declared files %+v", b.Declared)
	}
	if b.Versions != 1 {
		t.Errorf("versions fetched %d, want 1: declaring is not usage", b.Versions)
	}

	// A build that only declared still reads.
	only := part(1, ledger.DeclaredComponent{Package: "pkg:npm/left-pad", Version: "1.3.0"})
	only.Identity, only.Parts = "team-a/api~b2", 1
	if _, err := s.Declare(ctx, []ledger.DeclaredPart{only}); err != nil {
		t.Fatal(err)
	}
	b2 := buildNamed(t, s, pool, "b2")
	if len(b2.Components) != 1 || b2.Components[0].Observed || !b2.Components[0].Declared || b2.ProjectID == "" {
		t.Errorf("declare-only build %+v", b2)
	}
}

func buildNamed(t *testing.T, s *store.Store, pool *pgxpool.Pool, name string) ledger.BuildUsage {
	t.Helper()
	id := scalar[pgtype.UUID](t, pool, "SELECT id FROM identity.builds WHERE external_id = $1", name)
	b, err := s.Build(t.Context(), postgres.ULID(id))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
