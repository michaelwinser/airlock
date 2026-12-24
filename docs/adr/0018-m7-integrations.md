# ADR-0018: Third-party integrations in M7: a faked Dependency-Track in PR CI, ClamAV as the reference scanner, Standard Webhooks signing, VEX that rules opt into

- **Status:** Accepted (owner, 2026-12-24)
- **Date:** 2026-12-24
- **Design reference:** DESIGN.md §6.2, §6.8, §6.9, §8.1; FR-5.5, FR-7.1–FR-7.4; ADR-0010, ADR-0017

## Context

M7 connects Airlock to tools that consume its data and contribute findings (ROADMAP M7, G6). Four choices shape it.

- **Dependency-Track in CI.** Dependency-Track v5 (generally available since June 2026) needs 4 GB or more of memory, and reports findings only after it has mirrored vulnerability feeds from the internet. PR CI must not depend on the internet (ARCH-TEST-2). Its REST API v1 is kept in v5, in maintenance mode, with paginated lists and some changed response schemas; v2 is new.
- **A reference artifact scanner.** The admission fan-out mode and the `scan` requirement work with any service that speaks the engine's scanner contract (the engine's docs, "Scanner HTTP contract"). A reference adapter shows the contract working with a real tool.
- **Webhook signing.** M7 generalizes outbound webhooks (all event types, signing). Receivers will depend on the signature scheme, so it is hard to change once shipped.
- **VEX and policy.** A VEX statement ("not affected") hides a finding in reports. If it also removed the advisory from policy, a VEX statement, which anyone with the API can make, would silently lift a deny rule: a relaxation of enforcement (ARCH-FAIL-2).

## Decision

1. **Dependency-Track is faked in PR CI and run for real nightly.** `test/fixtureregistry` serves a fake of the API subset Airlock uses (project lookup and creation, BOM upload, findings). PR CI, the e2e suite and the demo use it. A separate workflow, nightly and on demand, runs the Dependency-Track e2e scenarios against the real v5 image, with a finding from an internal vulnerability the test creates. Airlock targets REST API v1 of v5.
2. **ClamAV is the reference scanner.** A small adapter (`airlock-clamav`, Go, MIT) speaks the engine's scanner contract and sends the artifact's bytes to `clamd` (a separate process in its own container; ClamAV is GPL-2.0, used only over its socket protocol, as the engine is). CI loads a tiny offline signature database; production uses ClamAV's own updates.
3. **Webhooks are signed per Standard Webhooks** (standardwebhooks.com): `webhook-id`, `webhook-timestamp` and `webhook-signature` (`v1,` and a base64 HMAC-SHA256 over `id.timestamp.body`, with a `whsec_` secret per endpoint). Receivers can use the published libraries.
4. **Rules opt into VEX.** Each advisory fact gains `vex`, the VEX status that applies to the version (`not_affected`, `affected`, `fixed`, `under_investigation`, or empty). A rule ignores not-affected advisories only if its CEL says so, for example `advisories.exists(a, a.severity == "critical" && a.vex != "not_affected")`. No setting relaxes rules wholesale.

## Alternatives considered

- **Real Dependency-Track in PR CI.** It tests the real API on every change but adds minutes and gigabytes to every run, and findings would still come from a test-made vulnerability.
- **Fake only.** Fastest, but nothing would show the fake matches the real API.
- **Trivy as the reference scanner.** It finds vulnerabilities, secrets and misconfiguration, which for language packages overlaps Airlock's own OSV matching; malware is what admission scanning is for.
- **A custom signature header.** Simpler to describe, but every receiver would write its own verifier.
- **An org setting that drops not-affected advisories from policy, or VEX in reports only.**

## Consequences

- A second CI workflow (`dtrack-nightly`) pulls the Dependency-Track images; PR CI does not.
- A new binary (`airlock-clamav`) and, in the dev stack, `clamd` and adapter containers (ARCH-ADR-1). The fixtures stack also runs a fixture scanner in `test/fixtureregistry`.
- Webhook bodies are unchanged; signing adds headers. An endpoint without a secret is sent unsigned, as in v1.
- `vex` is an additive field of the policy facts and of findings in the API.
