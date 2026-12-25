# Architecture Decision Records

Each record states one accepted decision. They are never edited after acceptance; a new ADR supersedes an old one (ARCH-ADR-2). Copy [template.md](template.md) to add one.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-engine-as-separate-process.md) | Run the engine as a separate, pinned, unmodified process | Accepted |
| [0002](0002-edge-sidecar.md) | Put an edge sidecar in front of the engine | Accepted |
| [0003](0003-signed-snapshot-pull.md) | Distribute policy to the data plane as signed, pulled snapshots | Accepted |
| [0004](0004-postgres-only-control-plane.md) | Use PostgreSQL as the control plane's only stateful dependency | Accepted |
| [0005](0005-cel-for-rules.md) | Write policy rules in CEL | Accepted |
| [0006](0006-decisions-as-records.md) | Make policy decisions first-class records | Accepted |
| [0007](0007-observed-and-declared-usage.md) | Define usage as observed plus declared, reconciled | Accepted |
| [0008](0008-modular-monolith.md) | Build the control plane as a modular monolith | Accepted |
| [0009](0009-server-rendered-ui.md) | Build the web UI with server-rendered templates and htmx | Accepted |
| [0010](0010-integrate-dependency-track.md) | Integrate with Dependency-Track rather than replicate it | Accepted |
| [0011](0011-asserted-identity-first.md) | Start with asserted identity in native credential fields | Accepted |
| [0012](0012-org-wide-policy-first.md) | Keep policy org-wide until identity is verified | Accepted |
| [0013](0013-mit-licence.md) | License Airlock under MIT | Accepted |
| [0014](0014-tiered-ledger.md) | Store the ledger in tiers with retention as configuration | Accepted |
| [0015](0015-engine-config-via-engine-cli.md) | Apply engine configuration with the engine's own CLI, shipped in the edge image | Accepted |
| [0016](0016-build-uploads-through-the-edge.md) | Build metadata and declared lockfiles go through the edge | Accepted |
| [0017](0017-approvals-and-waivers-over-engine-cooldown.md) | Approvals and waivers work with the engine's cooldown; release data comes from a swappable source | Accepted |
| [0018](0018-m7-integrations.md) | Third-party integrations in M7: faked Dependency-Track in PR CI, ClamAV reference scanner, Standard Webhooks signing, opt-in VEX in policy | Accepted |
| [0019](0019-m9-split-storage-and-archive-format.md) | Split M9 into M9a and M9b; exports and the archive through gocloud.dev/blob with the engine's `storage.url` forms; Parquet archives | Accepted |
| [0020](0020-m9b-local-accounts-roles-and-web-ui.md) | M9b: local accounts and roles first, OIDC later; the web UI as an in-process API client | Accepted |
