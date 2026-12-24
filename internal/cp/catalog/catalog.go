// Package catalog is the control plane's catalog module (DESIGN §4.3):
// the packages, versions and artifacts the edges have served. In M2 it is
// filled from usage events; registry metadata, licenses and provenance
// come later. This root package holds the Service interface and its types
// (ARCH-MOD-1); catalog/store implements it on PostgreSQL.
package catalog

import (
	"context"
	"time"
)

// Seen is one artifact an edge served.
type Seen struct {
	Ecosystem string // such as "npm"
	Package   string // versionless package URL, such as pkg:npm/lodash
	Version   string
	Filename  string // empty if the request named no file
	At        time.Time
}

// VersionKey names a version.
type VersionKey struct {
	Package string // versionless package URL
	Version string
}

// Version is a version in the catalog.
type Version struct {
	ID int64
	VersionKey
}

// Service records and looks up packages in the catalog.
type Service interface {
	// Record upserts the packages, versions and artifacts seen, keeping
	// the earliest time each was seen, and returns each version's ID.
	Record(ctx context.Context, seen []Seen) (map[VersionKey]int64, error)
	// Versions returns the versions with the given IDs; unknown IDs are
	// left out.
	Versions(ctx context.Context, ids []int64) ([]Version, error)
	// VersionsOf returns a package's versions, or only version when it is
	// not empty.
	VersionsOf(ctx context.Context, pkg, version string) ([]Version, error)
	// VersionsAfter returns up to limit versions with IDs above after, in
	// ID order: every version, a page at a time.
	VersionsAfter(ctx context.Context, after int64, limit int) ([]Version, error)
}
