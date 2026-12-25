// Package query is the reports module's SQL, compiled by sqlc
// (CODE-DB-1) from *.sql in this directory against the reports migration
// and the published views of other modules (published_views.sql), so it
// cannot reach another module's tables (ARCH-MOD-3, ARCH-MOD-4).
package query

//go:generate sqlc generate
