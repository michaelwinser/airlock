# The control-plane API

`airlock-cp` serves its API under `/v1` (DESIGN §8.1). The contract is
[`api/openapi.yaml`](../api/openapi.yaml), OpenAPI 3.1; the Go types, the
server interface and the client `airlockctl` uses are generated from it
(`make generate`, ARCH-API-1). Within `/v1`, changes are additive only
(ARCH-API-3). Additive includes new values of an enum in a response, such
as `pending` among decision states in M6: clients must tolerate values they
do not know.

## Authentication

Every `/v1` request needs `Authorization: Bearer <token>`, except signing
in. A token is one of:

- the **admin token** (`auth.admin_token`, docs/configuration.md): every
  permission, for automation and the CLI;
- an **edge token** (`alk_edge_…`): only the data-plane endpoints;
- a person's **session token** (`als_…`, ADR-0020): `POST /v1/sessions`
  with `{"name", "password"}` of an account in the users file
  (`auth.users_file`) returns one, valid for `auth.session_ttl` (12h by
  default) or until `DELETE /v1/sessions/current`. A wrong name or
  password is `unauthorized` without saying which. What a person may do
  is their roles' (DESIGN §10), read from the users file on each request,
  so a role removed there is gone at once; a session of a user removed
  from the file stops working.

What each role may call (`internal/cp/api/roles.go`; each role includes
those above it, and an approver role includes `viewer`):

| Role | May |
|---|---|
| `viewer` | read everything except exports; `GET /v1/me`; sign out |
| `developer` | and ask for approvals, dry-run policies, create and read exports |
| `approver:<group>` | (with `viewer`) decide approval requests that name `<group>`, or name no group |
| `policy-admin` | and apply and delete policies, add and revoke waivers and VEX statements, ingest findings, sync Dependency-Track |
| `admin` | everything the admin token may: settings, projects, edges and their tokens, rehydrating the archive, and any approval |

A person's actions are recorded under their name: the `by` field the API
asks for must be their own name (or empty); the audit log's actor is
`user:<name>`. With the admin token, `by` is the name given, as before.
A person deciding an approval request that wants a group they do not
approve for gets `forbidden`, saying which group.

`GET /v1/me` says who a token is: `admin`, an edge, or a person with
their roles and when their session ends. Signing in and out is audited
(`session.start`, `session.end`).

## Status

`GET /v1/status` reports the build version, the database (reachable, schema
version), the ledger's retention settings in days (0 is forever) and up to
50 edges, each with when its token last authenticated, to the minute. That
is in practice when it last delivered events. Edges are left out while the
database is unreachable. It also lists background jobs by kind (queued, and
dead: failed for the last time), and, unless `vuln.enabled` is off, the
advisory count and each OSV feed's last sync and last error.

## Settings

`GET /v1/settings` and `PATCH /v1/settings` read and change the org-wide
settings. A PATCH changes only the fields it names, is audited
(`settings.update`), and is not written at all if it changes nothing. In M2
the one setting is `identity.require_registered_project` (DESIGN §5): edges
refuse identities whose project is not registered. Edges apply it from the
next snapshot, within 60 s.

## Policies

`PUT /v1/policies/{name}` applies a policy document (DESIGN §7.4): the body
is `{"source": "<YAML>"}`. The control plane compiles it and puts it in
force as that policy's next revision, audited as `policy.apply`; applying
the source already in force changes nothing and answers `changed: false`.
A document that does not compile is refused with `bad-request`, and
`errors` lists every problem, each naming its rule. `GET /v1/policies`
lists the policies in force, `GET /v1/policies/{name}` returns one with
its source as applied, and `DELETE /v1/policies/{name}` takes one out of
force (`policy.delete`); every revision is kept. Every policy in force
applies: their rules are combined.

## Decisions

The policy module decides every catalog version (DESIGN §7.3, §7.4, §7.5):
`allowed`, `pending` (an approval rule matched and the version is not
approved) or `denied` by enforce rules, plus a shadow state with monitor
rules enforced too. A match an approval or a waiver satisfies is kept, with
`satisfied` saying which, and does not count. It decides again when a policy is applied or deleted
(every version), when a version is first seen, when matching changes a
version's advisories, and once each time the control plane starts.
`GET /v1/decisions/{id}` returns a decision by the ID a refusal names, and
`GET /v1/packages/{purl}/decision` the decision on a versioned package URL;
both include the rules that matched, with the advisories that made each
match as evidence, and every change with its cause.
`GET /v1/packages/{purl}/why` (`airlockctl why`) reconstructs a refusal:
the decision and its history, the first snapshot revision that carried its
current state (edges enforce it from then on), and the age rules that apply
to the version's ecosystem. A version the control plane has not seen
answers 200 with no `decision`, so its cooldown still shows. From M6 it
also gives `published_at` (from release data) and `cooldown_until`, when
the version leaves cooldown, or `cooldown_lifted` (`approved` or `waived`).
From M7, `scans` lists artifact scanners' verdicts on the version
(`pass`, `fail`, `error`; reason and findings), newest first, as edges
shipped them (`scan.verdict` events, DESIGN §7.6), and `rescans` the scans
the version's scan rules ask edges for (`scanner`, `rule`, `requested_at`).
A rule's `scan` (`scanner`, `valid_for`) is set for a scan rule (`require:
{scan: …}`). From M7 a `usage.artifact` event carries `path`, where the edge
served an artifact whole, so edges can fetch it to have it scanned again.

**Approvals** (DESIGN §7.5). A version an enforce approval rule matches
is `pending`, and gets one approval request (`apr_…`): `GET /v1/approvals`
lists them by state (`open` by default; `airlockctl pending`), and
`GET /v1/approvals/{id}` returns one by ID or versioned package URL.
`POST /v1/approvals:decide` takes `{purl, decision: approve|deny, by,
reason}` (`airlockctl approve|deny`): approving satisfies the version's
approval rules and lifts its cooldown, denying makes the rules deny it (a
reason is required), and either can be given again to change the answer.
`POST /v1/approvals` takes `{purl, by, reason}` (`airlockctl request`): it
puts the version in the catalog and opens a request for it, for a version
needed before any build fetched it, such as one still in cooldown. `by` is
the name of the person; until M9 any admin-token holder can approve, so it
is recorded, not verified. All three changes are audited
(`approval.request`, `approval.approve`, `approval.deny`) and sent as
webhooks (docs/webhooks.md). A version without a request cannot be
decided: ask for it first.

**Waivers** (DESIGN §7.5). `POST /v1/waivers` takes `{purl, rules, reason,
by, expires_at}` (`airlockctl waiver add`): while it is in force, the named
rules, which must be in force, do not count against the version, or every
version of a versionless package URL; waiving an age rule lifts cooldown.
It lasts at most 365 days. `GET /v1/waivers` lists those in force (`?all=true`
for expired and revoked ones too; `airlockctl waiver list`), `GET
/v1/waivers/{id}` returns one, and `POST /v1/waivers/{id}/revoke` takes
`{by}` (`airlockctl waiver revoke`). Adding, revoking and expiry decide the
covered versions again. Audited as `waiver.add` and `waiver.revoke`, and
sent as webhooks.

`POST /v1/policies:dryRun` (`airlockctl policy dry-run <file>`) takes
`{name, source}`, evaluates every catalog version under the policies in
force and under them with the candidate in place of the policy of that
name, and lists each version whose state or shadow state would change,
before and after, with the projects that used it in the last 30 days (at
most 20 per version). Nothing is recorded. At most 1000 changes are listed;
`total` counts them all. A document that does not compile is refused as by
apply.

## Ledger

- `GET /v1/packages/{purl}/users`: the projects that fetched a package, one
  row per project and version, most recently used first, with build counts
  and the last build. Escape the package URL as one path segment
  (`pkg%3Anpm%2Flodash`); add `@version` to ask about one version. Package
  URLs are compared as the edge writes them (docs/ecosystems.md), for
  example with PyPI names normalized.
- `GET /v1/projects/{project}/usage`: the versions a project fetched.
- `GET /v1/projects/{project}/builds`: the project's builds that fetched
  artifacts, most recent first.
- `GET /v1/builds/{build}`: what a build fetched. `{build}` is `bld_…` or
  `project~build`. From M5 it also has the build's `metadata` (commit,
  branch, pipeline URL, start and end, as the CI job sent them, docs/ci.md)
  and, once the build declared a lockfile or SBOM, the reconciliation
  (FR-3.5): each fetched component's `declared`, `declared_only` (versions
  the files name that the build did not fetch through Airlock: served from
  a client cache, or fetched around Airlock) and `declared_files`. A file
  arrives in parts; it is complete when `parts_received` equals `parts`.

- `GET /v1/anomalies`: flags for people to look at, newest first, with
  `?project=` for one project's. In M2 the one kind is `new_network`: a
  project seen from a network (a /24, or /64 for IPv6) it was not seen from
  before. A project's first network is its baseline. IDs are `anm_` and the
  ID of the event that raised it.

- `GET /v1/ledger/archive` (`airlockctl ledger retention`, `ledger
  archive`): the tiers' retention and every month the archive sweep moved
  to storage (docs/archive.md), with rows, bytes, SHA-256 and any
  rehydrated copy.
- `POST /v1/ledger/archive/{month}/rehydrate` with `{"ttl_days": 1..30}`
  (default 7; `airlockctl ledger rehydrate 2026-09 --ttl 3d --wait`):
  queues loading the month into `ledger.rehydrated_YYYY_MM` and answers
  202. Asking again for a loaded month extends it. A month not archived is
  `not-found`; without storage, `bad-request`.

Only artifact downloads that succeeded count (DESIGN §9, "As built in M2"),
except for anomalies, which any shipped event with a project and a source
IP can raise. In M2 edges ship package downloads only.

## Vulnerabilities

Findings are versions OSV advisories affect (DESIGN §6.8), kept current as
advisories change and the catalog grows, and versions other tools report
as affected (DESIGN §7.6). OSV often reports one
vulnerability under several IDs (a GHSA and a RUSTSEC advisory that alias
each other and a CVE, say): those are one finding. Its `advisory` is the
most severe of them still open, `also_known_as` lists every other ID, and
it is open while any of them affects the version. With `vuln.enabled` off,
these endpoints answer `bad-request`.

- `GET /v1/findings`: findings, most severe first, then newest. Scope with
  at most one of `?project=` (versions the project used), `?build=`
  (versions the build fetched or declared) and `?package=` (a versionless package URL);
  none means org-wide. `?severity=` is the lowest to include (`critical`,
  `high`, `medium`, `low`); `?state=` is `open` (the default), `resolved`
  or `all`. Each has a `summary` of the vulnerability (the advisory's own;
  where it has none, as some PyPI advisories do, another advisory's of the
  same vulnerability, or else the first sentence of its details), and the
  advisory's summary, severity, CVSS score and
  aliases, and `fixed_in`, the lowest version the advisory says fixes it.
  A resolved finding says why: `withdrawn`, or `not_affected` when the
  advisory, or the report's source, no longer names the version.
  `sources` says who reported it (from M7): `osv` for Airlock's own
  matching, and each report's source; `?source=` keeps findings a source
  reported. `vex` is the VEX statement in force for it, if any; findings
  a statement says are `not_affected` are left out unless
  `?not_affected=show`.
- `POST /v1/findings:ingest?source=&format=`: a report from another tool,
  as the raw body (`application/octet-stream`, at most 16 MiB). `format` is
  `osv` (osv-scanner's JSON output, or OSV records whose `affected` entries
  list versions; ranges alone are not read), `cyclonedx` (a CycloneDX VDR
  or VEX in JSON: components with package URLs are the versions it names;
  a vulnerability's `affects` names them by `bom-ref` or package URL; one
  whose `analysis.state` is `not_affected`, `false_positive`, `resolved` or
  `resolved_with_pedigree` is not a finding), or `sarif` (SARIF 2.1.0: each
  result is the rule's vulnerability in the version a package URL in its
  `properties.purl` or a logical location names; severity from the rule's
  `security-severity`, else the level; results without a package URL are
  skipped). The findings of `source` for
  the versions the report names become exactly the report's; versions not
  in the catalog are added. A report's findings never change another
  source's, and are one finding with others of the same vulnerability by
  alias. Advisories Airlock does not have are stored from the report (OSV's
  own record replaces one if OSV publishes it). Policy rules see them, as
  `advisories`, like Airlock's own. Answers what changed:
  `{source, versions, opened, resolved}`. Audited as `findings.ingest`.
  `source` is lower-case letters, digits and hyphens, and not `osv`.
- `POST /v1/vex`: records a VEX statement, `{advisory, purl, versions?,
  status, justification?, detail?, by}`. `advisory` is any ID of the
  vulnerability; the statement covers its findings whichever ID or source
  reported them. `purl` is versionless for every version, or versioned for
  one; or give a versionless one and `versions`, a vers range such as
  `vers:npm/>=1.0.0|<2.0.0` (Go versions without their `v`). `status` is
  `not_affected` (which needs a `justification` or `detail`), `affected`,
  `fixed` or `under_investigation`. The newest statement that covers a
  version is the one in force. The versions it covers are decided again
  (cause `vex statement`). Policy rules see the status as an advisory's
  `vex` and are relaxed only where one tests it. Audited as `vex.add`.
  CycloneDX reports sent to `findings:ingest` make statements from their
  `analysis` too (author and source are the report's source), each
  replacing that source's earlier statement of the same vulnerability and
  version; the source's statements of a version the report names but no
  longer analyzes are revoked.
- `GET /v1/vex?all=&package=`: statements in force (or all, with revoked
  and replaced ones), newest first. `GET /v1/vex/{id}`: one.
- `POST /v1/vex/{id}/revoke` `{by}`: takes one out of force; the versions it
  covered are decided again. Audited as `vex.revoke`.
- `POST /v1/connectors/dtrack/sync`: queues a read of Dependency-Track's
  findings and analyses now (DESIGN §7.6), besides the one every
  `dtrack.pull_every`; answers 202 before it runs. `bad-request` when
  `dtrack.url` is unset.
- `GET /v1/advisories/{advisory}`: one advisory by OSV ID or by any alias,
  such as `CVE-2021-25900` (where several advisories have the alias, the
  most severe), with every version the vulnerability affects or affected,
  open first, and for each the projects that used it (at most 100 each):
  "affected projects for advisory X".

## SBOMs

`GET /v1/builds/{build}/sbom` and `GET /v1/projects/{project}/sbom` return
an SBOM (DESIGN §6.7): `?format=cyclonedx`
(CycloneDX 1.6 JSON, `application/vnd.cyclonedx+json`, the default) or
`?format=spdx` (SPDX 2.3 JSON, `application/spdx+json`). A build's lists
every version the build fetched or declared (docs/ci.md); a project's, every version it fetched on
the days (UTC) from `since` to `until` (`YYYY-MM-DD`; default the 30 days
up to today). `?branch=main` instead gives the SBOM of the project's newest
build on that branch, as `airlockctl ci begin` reported it (`airlockctl sbom
project --branch`). The document's component is the project (and the build's
name as its version). Each component has a package URL and these
annotations, CycloneDX properties or SPDX package annotations
(`name=value`, type `OTHER`):

| Annotation | Value |
|---|---|
| `airlock:observed` | `true`: an edge served it to the build (project) |
| `airlock:declared` | `true`: a lockfile or SBOM the build declared names it; always `false` in a project SBOM |
| `airlock:decision` | `allowed`, `denied`, or `none` when undecided |
| `airlock:decision-id` | the decision, when there is one (`airlockctl decision show`) |
| `airlock:monitor` | the state with monitor rules enforced, when it differs |
| `airlock:first-party` | `false` until first-party packages (M8) |
| `airlock:fetched-at` | when the build (project) first fetched it, absent if it did not; for a build whose events have left the hot tier, the build's first fetch |

There is no digest annotation yet: the engine does not report the hash of
what it served (upstream U1). `airlockctl sbom build|project` fetches
them (`--format`, `--out`).

## Data plane

`GET /v1/dataplane/snapshot` (edge tokens only) returns the signed snapshot
(DESIGN §8.2). Its `ETag` is the quoted revision; send it back in
`If-None-Match` and an unchanged snapshot is a 304 with no body. A new
revision is issued only when the content changes: a project registered, a
setting changed, or the signing key replaced. The body is
`{"snapshot": {…}, "key_id": "…", "signature": "ed25519:…"}`, where the
signature covers the exact bytes of `snapshot`; verify before parsing
(`internal/shared/snapshot`). The snapshot carries the identity mode,
`require_registered_project` and the sorted registered project paths.

From M4 an edge asks for `?schema=airlock.snapshot/v2`, which adds the
policy in force (its rules and fail mode), the denied decisions with the
reason a client is shown, the cooldown per ecosystem, and the digest of the
advisory index (DESIGN §7.4). Without the parameter the snapshot is v1,
identity only, for edges from before M4. Both forms of a revision share its
number; the v2 ETag ends in `-v2`, and v1's is the bare revision, as
before M4 (edges from then send `"<revision>"` back). A new revision is also issued when a
policy, a denied decision or the advisory index changes.
`GET /v1/dataplane/snapshot/parts/{digest}` (edge tokens only) returns a
part by the SHA-256 the snapshot names: gzip-compressed JSON, immutable,
which the edge checks against the digest. Only the newest few are kept.

Edges call `POST /v1/dataplane/events` with their edge token
(`airlockctl edge token`). The body's `schema` must be
`airlock.events/v1`. Delivery is at least once and idempotent on each
event's `id`: resend a batch until it gets a 200. The response says how
many events were `accepted` (new) and `duplicates` (already recorded),
and lists `rejected` events with a reason; resending those cannot
succeed. Unknown fields are ignored on this endpoint only.

## Reports

`GET /v1/reports` (`airlockctl report`) lists the report catalog: each
report's name, title, description and the parameters it takes.
`GET /v1/reports/{name}` (`airlockctl report <name>`) runs one, now, from
the modules' published views, and returns a table: `columns` (name and
type: `string`, `integer`, `number`, `time`, `date` or `list`) and `rows`
(arrays of values in column order; a missing value is `null`). `project`
(path or `prj_` ID), `since` and `until` (UTC dates, `YYYY-MM-DD`) apply
where the report takes them; any other is `bad-request`, as is a window
over 366 days.

| Report | What | Takes |
|---|---|---|
| `usage-by-ecosystem` | Per project and ecosystem, the packages and versions it used (default the last 30 days) | project, since |
| `version-drift` | Packages used in more than one version, or not in their newest known release by publish time (default 90 days) | project, since |
| `pending-age` | Versions waiting for approval or a requirement, oldest first, with hours waited | |
| `exposure` | Per day, open findings (once per vulnerability) in versions projects had fetched by then; VEX not applied (default 30 days) | project, since, until |
| `license-inventory` | Per declared license, the packages, versions and projects in use (default 90 days); `unknown` where the registry does not declare one per version (PyPI and Go) | project, since |
| `blocked-fetches` | Fetches refused with 401 or 403 (default 7 days), with the version's decision now and a best reading of why | project, since |

`airlockctl top` is a live text dashboard built from `GET /v1/status` and
four reports (today's usage, exposure, the pending queue and blocked
fetches), redrawn every `--interval` (default 2s); `--once` prints one
frame without terminal codes.

Licenses come from the releases job (`upstream`, docs/configuration.md),
which records the license each registry declares per version: npm, Cargo
and RubyGems do; PyPI and the Go module proxy declare one only for a
package's latest release, which does not say what older versions were
under, so their versions show as `unknown`. A license is recorded as
declared, not checked or normalized; policy rules do not read it yet.

## Exports

`POST /v1/exports` (`airlockctl export create`) starts an export of a
dataset, `usage` (one row per project and version it used, as
`/v1/projects/{project}/usage` lists them) or `events` (every fetch still
in the hot ledger; `since` and `until` bound it), `decisions` (one row
per decided version: state, the state with monitor rules enforced, the
rules that matched) or `findings` (one row per finding, any source, open
or resolved, as stored: VEX statements are not applied, so it can list
findings `/v1/findings` hides), as `csv` (the default) or `jsonl`,
optionally for one `project` (for decisions and findings, the versions
it used). In CSV a list is joined with `;`; in JSON lines it is an array,
and a missing value is `null`. It answers 202 with the export,
`queued`; a background job writes it to storage (`storage.url`,
docs/configuration.md). Without storage the endpoints answer
`bad-request`. `GET /v1/exports/{id}` (`airlockctl export show`) gives its
state and, once `done`, each file's name, rows, bytes, SHA-256 and a
download link valid for `storage.link_ttl` (15 minutes by default); each
read signs fresh links. A link is a path under `/downloads/` to resolve
against the API's address, or with S3 storage a presigned URL; it needs no
token, and an expired or altered one answers 403. `GET /v1/exports` lists
the newest 100 without their files. `airlockctl export create --download
<dir>` waits, downloads, and checks each file's SHA-256.

## Lists

List endpoints return `{"items": [...], "next_cursor": "..."}`. Pass
`next_cursor` back as `cursor` for the next page; it is absent on the last
page. `limit` is 1 to 500 (default 100). Cursors are opaque (ARCH-API-8).

## IDs

IDs are ULIDs with a type prefix (ARCH-DATA-6): `prj_` for projects,
`bld_` for builds, `edg_` for edges, `tok_` for tokens, `anm_` for
anomalies, `d_` for decisions, `apr_` for approval requests, `w_` for
waivers, `fnd_` for findings and `exp_` for exports. Wherever an endpoint takes a
project, it also takes the project's path, with `/` written as `%2F`; an
edge is named by its name.

## Projects and edges

A project is listed once it is registered or once a build names it;
`registered_at` says which. `POST /v1/edges/{edge}/tokens` returns the
token's secret once; the control plane keeps only a hash. Every response
carries `Cache-Control: no-store`.

## Errors

Every error is an RFC 9457 problem (`application/problem+json`) with a
`type`, a `title`, the `status` and, usually, a `detail` saying what went
wrong in this case. `type` is stable per kind and links to the kind's
section below (ARCH-API-7). A kind never changes meaning (ARCH-API-6); new
kinds may be added, so clients should treat an unknown `type` by its
`status`.

### unauthorized

401. The request has no `Authorization: Bearer` header, or its token is not
valid. The response carries `WWW-Authenticate: Bearer`.

### not-found

404. No such endpoint, or no such object.

### conflict

409. The object already exists, such as a project path that is already
registered.

### forbidden

403. The token is valid but cannot call this endpoint: an edge token
outside `/v1/dataplane`, or the admin token on it.

### bad-request

400. The request does not match the API: a malformed parameter or body,
an unknown field in a JSON body (bodies are decoded strictly, ARCH-API-5),
or a value the control plane rejects, such as an invalid project path. The
detail names the problem; when there are several, as in a policy document,
`errors` lists each one.

### unavailable

503. The control plane could not complete the request in time, usually
because its database is unreachable. Retry with backoff.

### internal

500. An unexpected error. The control plane logged it; the response does
not repeat it.
