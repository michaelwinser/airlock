// Package classify maps a package client's request path to what it
// fetched: an artifact or metadata, and the package URL, version and file
// name where the path determines them (DESIGN §4.2).
//
// The gateway classifies every request and writes the result into its
// request log; the shipper turns artifact results into usage events (M2).
// Classification is the edge's workaround for U1, the engine not yet
// writing the package URL into its access log (DESIGN §11); it is also
// needed for identity-aware checks, which the engine cannot make.
//
// Each ecosystem has its own sub-package (ARCH-ECO-2) whose Classifier
// works on the decoded path below the ecosystem's gateway prefix, as the
// engine serves it. Package URLs are normalized once, here (ARCH-DATA-7).
// Classifiers are pure: no I/O, no clock. They never fail; an unrecognized
// path is KindOther. Paths come from clients, so every classifier is
// fuzzed (ARCH-SEC-5) and every result it returns is a valid package URL.
package classify
