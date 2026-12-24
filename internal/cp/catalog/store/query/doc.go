// Package query is the catalog module's SQL, compiled by sqlc
// (CODE-DB-1) from *.sql in this directory against the catalog migration
// only, so it cannot reach another module's tables (ARCH-MOD-3).
package query

//go:generate sqlc generate
