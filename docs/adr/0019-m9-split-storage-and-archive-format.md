# ADR-0019: Split M9; store exports and the archive through gocloud.dev/blob; archive as Parquet

- **Status:** Accepted
- **Date:** 2026-12-25
- **Design reference:** DESIGN.md §4.3, §9.1; ADR-0014

## Context

M9 (ROADMAP) is the largest milestone: exports, the ledger archive, a report catalogue, `airlockctl top`, a web UI, and SSO with roles. ADR-0014 puts archived ledger months in object storage as Parquet, handed out through signed URLs, but chose neither a storage layer nor a library. The engine already stores its cache through `gocloud.dev/blob`, configured with one `storage.url` (`file://` or `s3://`, with `endpoint=` for S3-compatible stores and the `AWS_*` variables for credentials). M8 is on hold until the owner has discussed engine routing (U5, issue #78) with the engine's maintainer, so M9 goes next.

## Decision

The owner decided (2026-12-25):

1. **M9 is split.** M9a is exports, the ledger archive and rehydrate, the report catalogue and `airlockctl top`. M9b is the web UI (read-only, then approve, deny and waive) with SSO and roles. Each has its own demo and acceptance. The SSO provider for tests is chosen when M9b starts.
2. **Storage uses the engine's storage layer and configuration shape.** The control plane writes exports and archive segments through `gocloud.dev/blob` and is configured with `storage.url`, in the forms the engine accepts (`file:///…`, `s3://bucket?…`), with credentials from the same environment variables. Airlock adds signed download links: presigned URLs where the backend signs (S3), and links the control plane signs and serves itself for `file://`. The dev stack and PR CI use `file://`, so no new service; S3 is tested nightly against an S3-compatible container.
3. **The archive format is Parquet**, written and read with `github.com/parquet-go/parquet-go` (pure Go, no cgo), with its layout documented so DuckDB, Spark or a warehouse can read it.

Dependency notes (CODE-DEP-3):

| Module | Licence | Maintenance | Why not the standard library or the approved list |
|---|---|---|---|
| `gocloud.dev` (blob, fileblob, s3blob) | Apache-2.0 | Google's Go Cloud project; commits weekly | The same storage layer and URLs as the engine, so operators configure both alike; S3 needs a client either way |
| `github.com/parquet-go/parquet-go` | Apache-2.0 | Active (commits this week) | Parquet has no standard-library implementation; this is the maintained pure-Go one |

Together they add about 350 packages to the build, most of them the AWS SDK v2 that S3 needs. The licence check in `make check` covers them.

## Alternatives considered

- **One M9 milestone.** A single acceptance for the data and UI halves, which are independent.
- **S3 only, with an S3-compatible container in the dev stack.** A new service everywhere, for what a directory serves in development.
- **Filesystem only for now.** Smallest, but production deployments would have to mount shared storage.
- **Compressed JSONL archives.** No new dependency, but larger and slower to query, and not what FR-3.6 names.

## Consequences

- ROADMAP: M8 is marked on hold; M9 becomes M9a and M9b.
- `airlock-cp` gains `storage.*` configuration (docs/configuration.md) and a storage package in the control plane.
- The archive sweep is the first job that drops ledger data from Postgres, as ADR-0014 decided: it exports, verifies, records the segment, and only then drops a month's partition. The retention defaults are unchanged: every `ledger.*` setting defaults to `0` (forever), so the sweep archives only for an operator who sets `ledger.hot`. DESIGN §9.1's suggested 90 days is not made a default (changing a retention default is the owner's decision, ARCH-DATA-9).
