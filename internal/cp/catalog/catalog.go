// Package catalog is the control plane's catalog module (DESIGN §4.3):
// the packages, versions and artifacts the edges have served. In M2 it is
// filled from usage events; from M6 the releases job (catalog/upstream)
// adds each version's publish time and new releases read from upstream.
// From M9a it also records each version's declared license. Provenance
// comes later. This root package holds the Service interface and its types
// (ARCH-MOD-1); catalog/store implements it on PostgreSQL.
//
// Published views (ARCH-MOD-4; migration 0029), a stable contract for
// the reports module, whose columns are only ever added:
//   - catalog.pv_versions: id, purl (versionless), ecosystem, version,
//     first_seen_at, published_at (NULL while unknown), source (usage or
//     upstream), license (as the registry declares it; empty while
//     unknown; migration 0035).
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
	// Path is where the edge served the artifact, for rescans (DESIGN
	// §7.6): set only for an artifact it served whole.
	Path string
	At   time.Time
}

// Artifact is a version's artifact, where edges serve it.
type Artifact struct {
	Filename string
	Path     string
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
	PublishedAt time.Time // zero while unknown
}

// Release is a version as its registry lists it.
type Release struct {
	Version     string
	PublishedAt time.Time // zero if the registry does not say
	// License is the version's license as the registry declares it (an
	// SPDX expression, usually); empty if it does not say per version.
	License string
}

// Upstream reads what registries have released (ADR-0017). Its
// implementations are in catalog/upstream.
type Upstream interface {
	// Releases lists a package's versions; pkg is a versionless package
	// URL in the catalog's spelling.
	Releases(ctx context.Context, pkg string) ([]Release, error)
}

// Recorded is what RecordReleases changed.
type Recorded struct {
	Added     []int64 // versions put in the catalog
	Published []int64 // versions already there whose publish time was recorded or changed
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
	// ArtifactPaths returns, of each version given by ID, the artifact
	// with a path edges most recently served; versions without one are
	// left out.
	ArtifactPaths(ctx context.Context, ids []int64) (map[int64]Artifact, error)
	// VersionsAfter returns up to limit versions with IDs above after, in
	// ID order: every version, a page at a time.
	VersionsAfter(ctx context.Context, after int64, limit int) ([]Version, error)
	// PackagesToPoll returns up to limit packages edges served since
	// usedSince whose releases were last read before polledBefore, or
	// never, least recently read first.
	PackagesToPoll(ctx context.Context, usedSince, polledBefore time.Time, limit int) ([]string, error)
	// RecordReleases records a package's releases, read at at: the publish
	// times of versions the catalog has, and, as new versions, those
	// published since addSince that it does not. It marks the package
	// read.
	RecordReleases(ctx context.Context, pkg string, releases []Release, addSince, at time.Time) (Recorded, error)
}
