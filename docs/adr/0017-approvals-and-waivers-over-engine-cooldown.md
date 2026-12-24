# ADR-0017: Approvals and waivers work with the engine's cooldown; release data comes from a swappable source

- **Status:** Accepted (owner, 2026-12-24)
- **Date:** 2026-12-24
- **Design reference:** DESIGN.md §6.4, §7.3, §7.5; FR-4.3, FR-4.7, FR-4.8, FR-4.10, FR-4.11; ADR-0015

## Context

M6 brings asynchronous requirements: a version can be `pending` until something happens. DESIGN §6.4 listed four kinds of evaluator: `time`, `scan`, `approval` and `advisory`.

- **Time.** Since M4, an age rule (`require: {age}`) is rendered as the engine's cooldown. The engine reads publish times itself from each registry, at request time, including the second documents some ecosystems need (the RubyGems versions API). A control-plane `time` evaluator would be a second notion of a version's age, from a second source of publish times, which could disagree with the engine about the same version.
- **Scan.** An external analyzer needs the artifact. Only the edge's engine holds it, so the control plane would have to issue signed links to files at the edge. M7 already plans the scanner adapters and "the `scan` evaluator wired to an external analyzer".
- **Publish times and new releases.** Pre-evaluation (FR-4.11) and `airlockctl why` ("when does this version leave cooldown?") need each version's publish time and the list of new releases of packages in use. The control plane does not have them: it talks only to OSV. `git-pkgs/enrichment` (MIT), which the engine also uses, puts several sources behind one interface: the registries' own APIs, ecosyste.ms, and deps.dev.

## Decision

1. **The engine stays the only cooldown.** Airlock builds no `time` evaluator. An age rule is engine cooldown, as in M4. `pending` means waiting for a person.
2. **Approvals and waivers can lift cooldown for what they cover.** An approved version is added to the engine's `cooldown.exempt` list. A waiver of an age rule exempts the waiver's versions; a waiver of a whole package sets the package's cooldown to `0` in `cooldown.packages`. The engine never exempts a version its denylist names, so an exemption cannot let a denied version through.
3. **`scan` moves to M7**, with the artifact access and scanner adapters it needs. M6 builds the requirement framework that it will use.
4. **Release data comes from a swappable source.** The catalog module reads publish times and version lists through one interface (`catalog.Upstream`), implemented with `git-pkgs/enrichment`. By default it asks each registry directly, through base URLs that can be configured (the fixture registry in CI). ecosyste.ms is an opt-in setting: it adds its "first seen" dates and its feed of recent releases, but it sends the name of every package in use to a third party. Other sources can be added behind the same interface. If the source cannot be reached, release data is missing: `why` cannot say when cooldown ends, pre-evaluation waits, and nothing is let through.

## Alternatives considered

- **A control-plane `time` evaluator, as DESIGN §6.4 planned.** It could express age conditions the engine cannot, such as "a new package waits 14 days unless approved". But it would keep two clocks for one idea. Rejected by the owner.
- **Measure age from Airlock's first sighting of a version.** This needs no new outbound traffic, but "age" would then differ from the engine's, and there would be no pre-evaluation.
- **ecosyste.ms by default.** It needs fewer requests and gives first-seen dates out of the box, but every package name in use would go to a third party by default.

## Consequences

- ROADMAP M6 drops the `time` and `scan` evaluators. Its exit criterion "a time requirement moves a version from pending to allowed" becomes "an approval lifts one version's cooldown, and `why` shows when cooldown ends". M7 gains `scan`.
- The control plane makes outbound requests to the five registries, hourly by default, for packages used in the last 30 days (`upstream.*` settings, docs/configuration.md).
- The snapshot gains additive fields, which an edge from before M6 handles by refusing (failing closed):
  - pending versions travel in `decisions.denied` with `state: pending`, so such an edge refuses them as denied;
  - approval rules travel as `effect: deny` rules with an `approval` field, so it refuses what they match;
  - it ignores `exemptions`, from which a newer edge renders the engine's `cooldown.exempt` and `cooldown.packages`, so it lifts no approval and no cooldown.
