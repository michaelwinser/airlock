// Package archtest enforces the import rules in
// docs/ARCHITECTURE_STANDARDS.md §2–§4 (ARCH-LAYOUT-1..5, ARCH-MOD-1,
// ARCH-ENG-2) by inspecting the package graph reported by `go list`.
//
// It has no production code: the rules live in rules.go and are checked by
// archtest_test.go. A new import rule in the standards MUST come with a new
// rule here (ARCH-LAYOUT-5).
package archtest
