package postgres

import (
	"fmt"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/oklog/ulid/v2"
)

// IDs are ULIDs, stored as uuid (ARCH-DATA-6): the same 16 bytes.

// UUID converts a ULID string for storage.
func UUID(s string) (pgtype.UUID, error) {
	u, err := ulid.ParseStrict(s)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("invalid ID %q: %w", s, err)
	}
	return pgtype.UUID{Bytes: u, Valid: true}, nil
}

// ULID converts a stored uuid back to its ULID string.
func ULID(u pgtype.UUID) string {
	return ulid.ULID(u.Bytes).String()
}
