// Package audit writes the audit log (ARCH-SEC-6): one row per
// control-plane mutation, recording who did what to which object, and the
// object before and after. It owns the audit schema (ARCH-MOD-3); the api
// module is responsible for every mutation being audited, and each module
// calls Write inside the transaction that makes the change, so a change
// and its record commit together or not at all.
//
// Rows are facts: never updated or deleted (ARCH-DATA-4).
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/michaelwinser/airlock/internal/cp/audit/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
)

// Entry is one audited mutation.
type Entry struct {
	ID     string // ULID
	At     time.Time
	Actor  string // the authenticated principal, such as "admin"
	Action string // "<object>.<verb>", such as "project.create"
	Target string // "<kind>:<key>", such as "project:payments-api"
	Before any    // the object before, or nil when created
	After  any    // the object after, or nil when deleted
}

// Write records e using db, normally the caller's transaction.
func Write(ctx context.Context, db query.DBTX, e Entry) error {
	id, err := postgres.UUID(e.ID)
	if err != nil {
		return err //nolint:wrapcheck // Already says what is wrong.
	}
	before, err := marshal(e.Before)
	if err != nil {
		return err
	}
	after, err := marshal(e.After)
	if err != nil {
		return err
	}
	err = query.New(db).InsertEntry(ctx, query.InsertEntryParams{
		ID: id, At: pgtype.Timestamptz{Time: e.At, Valid: true},
		Actor: e.Actor, Action: e.Action, Target: e.Target, Before: before, After: after,
	})
	if err != nil {
		return fmt.Errorf("write audit entry %s %s: %w", e.Action, e.Target, err)
	}
	return nil
}

func marshal(v any) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encode audit entry: %w", err)
	}
	return b, nil
}
