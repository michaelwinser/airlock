// Package postgres connects airlock-cp to PostgreSQL, its only stateful
// dependency (ARCH-DATA-1), and applies the embedded migrations.
//
// Outbound dependency: PostgreSQL. Timeouts: connecting 10 s; every query
// takes its deadline from the caller's context (CODE-CTX-2). Failure: Open
// and Migrate fail startup, so airlock-cp does not serve without its
// schema; afterwards a failed query fails its API request with a 503 and
// /readyz reports not ready.
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/michaelwinser/airlock/internal/shared/obs"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// connectTimeout bounds establishing a connection.
const connectTimeout = 10 * time.Second

// Open connects to the database at url and checks that it answers.
func Open(ctx context.Context, url secret.String, maxConns int32) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url.Reveal())
	if err != nil {
		// pgx's message can quote the URL, password included (CODE-SEC-1).
		return nil, errors.New("parse database.url: not a valid PostgreSQL URL")
	}
	cfg.ConnConfig.ConnectTimeout = connectTimeout
	if maxConns > 0 {
		cfg.MaxConns = maxConns
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	pctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	if err := pool.Ping(pctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to database %s:%d/%s: %w", cfg.ConnConfig.Host, cfg.ConnConfig.Port, cfg.ConnConfig.Database, err)
	}
	return pool, nil
}

// Migrate applies every migration in fsys not yet applied, holding a
// session advisory lock so that replicas starting together take turns. It
// returns the schema version afterwards.
func Migrate(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS, log *slog.Logger) (int64, error) {
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return 0, fmt.Errorf("migration lock: %w", err)
	}
	db := stdlib.OpenDBFromPool(pool)
	p, err := goose.NewProvider(goose.DialectPostgres, db, fsys, goose.WithSessionLocker(locker))
	if err != nil {
		_ = db.Close() // Already failing.
		return 0, fmt.Errorf("load migrations: %w", err)
	}
	defer func() { _ = p.Close() }() // Closes db, not the pool; nothing to report.
	results, err := p.Up(ctx)
	for _, r := range results {
		log.InfoContext(ctx, "migration applied", obs.KeyMigration, r.Source.Version, "file", r.Source.Path, "duration_ms", r.Duration.Milliseconds())
	}
	if err != nil {
		return 0, fmt.Errorf("apply migrations: %w", err)
	}
	v, err := p.GetDBVersion(ctx)
	if err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	return v, nil
}

// SchemaVersion returns the newest applied migration.
func SchemaVersion(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	var v sql.NullInt64
	err := pool.QueryRow(ctx, `SELECT max(version_id) FROM goose_db_version WHERE is_applied`).Scan(&v)
	if err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	return v.Int64, nil
}
