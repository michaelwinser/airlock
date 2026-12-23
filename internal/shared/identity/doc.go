// Package identity parses and formats the asserted identity that package
// clients present: `<project>[~<build>]` (DESIGN §5.1), for example
// `payments-api` or `team-a/payments-api~build-0123`.
//
// Invariants: a parsed Identity is always valid, and String returns the
// canonical form that Parse accepts. Project names are lowercase so that one
// project cannot be recorded under several spellings; Parse rejects
// uppercase rather than folding it, and says so.
//
// The edge (ARCH-SEC-1) is the only place that parses client input; other
// code receives an Identity.
package identity
