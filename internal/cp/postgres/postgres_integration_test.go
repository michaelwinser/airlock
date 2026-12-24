//go:build integration

package postgres_test

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/secret"
	"github.com/michaelwinser/airlock/migrations"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// TestMigrateFromEmpty applies every migration to an empty database, then
// again, which must be a no-op (DESIGN §12: migrations up from empty).
func TestMigrateFromEmpty(t *testing.T) {
	pool, _ := pgtest.Empty(t)
	v, err := postgres.Migrate(t.Context(), pool, migrations.FS, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if v < 1 {
		t.Fatalf("schema version %d after migrating", v)
	}
	again, err := postgres.Migrate(t.Context(), pool, migrations.FS, quiet)
	if err != nil || again != v {
		t.Fatalf("second migrate: version %d (%v), want %d", again, err, v)
	}
	got, err := postgres.SchemaVersion(t.Context(), pool)
	if err != nil || got != v {
		t.Fatalf("SchemaVersion = %d (%v), want %d", got, err, v)
	}
}

// TestMigrateFailureStops: a broken migration fails Migrate and leaves the
// version at the last good one.
func TestMigrateFailureStops(t *testing.T) {
	pool, _ := pgtest.Empty(t)
	fsys := fstest.MapFS{
		"0001_x_ok.sql":     {Data: []byte("-- +goose Up\nCREATE TABLE ok (id int);\n")},
		"0002_x_broken.sql": {Data: []byte("-- +goose Up\nCREATE TABLE ok (id int);\n")},
	}
	if _, err := postgres.Migrate(t.Context(), pool, fsys, quiet); err == nil {
		t.Fatal("Migrate succeeded with a failing migration")
	}
	if v, err := postgres.SchemaVersion(t.Context(), pool); err != nil || v != 1 {
		t.Fatalf("SchemaVersion = %d (%v), want 1", v, err)
	}
}

func TestOpenErrorsHideTheURL(t *testing.T) {
	_, err := postgres.Open(t.Context(), secret.New("postgres://u:hunter2@127.0.0.1:1/x?connect_timeout=1"), 1)
	if err == nil {
		t.Fatal("Open succeeded against a closed port")
	}
	_, err2 := postgres.Open(t.Context(), secret.New("::hunter2::"), 1)
	for _, e := range []error{err, err2} {
		if e == nil || strings.Contains(e.Error(), "hunter2") {
			t.Errorf("error %v reveals the password", e)
		}
	}
}
