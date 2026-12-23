// Package migrations holds the control plane's SQL migrations, embedded
// into airlock-cp, which applies them at startup with goose (CODE-DB-2).
//
// Files are named NNNN_<module>_<description>.sql. Each module owns one
// schema (ARCH-MOD-3) and creates it in its first migration. A migration
// merged to main is never edited (ARCH-DATA-2); its Down section exists
// for local development only. Migrations must be safe online
// (ARCH-DATA-3).
package migrations

import "embed"

// FS holds the migration files.
//
//go:embed *.sql
var FS embed.FS
