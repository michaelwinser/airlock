// Package pgtest gives integration tests (CODE-TEST-5) a migrated database
// of their own on a real PostgreSQL server (ARCH-TEST-4), named by
// AIRLOCK_TEST_DATABASE_URL. `make test-integration` starts a throwaway
// server and sets it.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/shared/secret"
	"github.com/michaelwinser/airlock/migrations"
)

// EnvURL names the server's URL; its database is used only to create and
// drop per-test databases.
const EnvURL = "AIRLOCK_TEST_DATABASE_URL"

// New creates an empty database, applies every migration, and returns a
// pool on it and its URL. The database is dropped when the test ends.
func New(t testing.TB) (*pgxpool.Pool, secret.String) {
	t.Helper()
	pool, u := Empty(t)
	if _, err := postgres.Migrate(t.Context(), pool, migrations.FS, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	return pool, u
}

// Empty is New without migrations.
func Empty(t testing.TB) (*pgxpool.Pool, secret.String) {
	t.Helper()
	raw := os.Getenv(EnvURL)
	if raw == "" {
		t.Fatalf("%s is not set: run `make test-integration`", EnvURL)
	}
	admin, err := pgx.Connect(t.Context(), raw)
	if err != nil {
		t.Fatalf("connect to %s: %v", EnvURL, err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	b := make([]byte, 8)
	_, _ = rand.Read(b) // Never fails (crypto/rand).
	name := "test_" + hex.EncodeToString(b)
	if _, err := admin.Exec(t.Context(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	dbURL := secret.New(u.String())
	pool, err := postgres.Open(t.Context(), dbURL, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		ctx := context.Background()
		c, err := pgx.Connect(ctx, raw)
		if err != nil {
			t.Errorf("drop %s: %v", name, err)
			return
		}
		defer func() { _ = c.Close(ctx) }()
		if _, err := c.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
	})
	return pool, dbURL
}
