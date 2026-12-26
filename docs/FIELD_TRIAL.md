# Field trial

After M9b (accepted 2026-12-25), roadmap milestones pause while Airlock is
used on real projects. The aim is to find what the fixture registry and the
demos cannot: real dependency trees, real client behaviour, and weeks of
updates from a bot. The owner decided the shape on 2026-12-25.

## Decisions

- **The architecture as built.** One shared edge and control plane, as in
  DESIGN. Running the edge inside each CI job is future work (issue #99),
  not part of the trial.
- **On the owner's network.** Everything runs on a TrueNAS host:
  - Airlock (control plane, edge, engine, PostgreSQL);
  - a Forgejo instance and its runner, for CI, so the trial costs no GitHub
    Actions minutes.
  Nothing is exposed to the internet.
- **Identity stays asserted.** It is acceptable on a private network.
  `require-registered-project` is on, so a mistyped project is refused
  rather than recorded. Project tokens stay in M10, needed before any edge
  faces the internet.
- **No published images yet.** The self-host bundle builds the images from
  source on the host. Publishing release images to ghcr.io is outward-facing
  and waits for the owner.
- **Renovate, not Dependabot.** Dependabot runs only on GitHub; Renovate
  supports Forgejo.

## Phases

Each phase ends with something the owner can watch or read: a demo for F0,
reports for the rest.

### F0: self-host packaging

`deploy/selfhost/`, a compose bundle for one Docker host, TrueNAS SCALE
first. It provides:

- images built from a checkout, pinned to a tag or commit;
- data on host paths, so TrueNAS datasets and snapshots cover them;
- generated secrets (the admin token, the snapshot signing key, the edge's
  enrollment), never committed;
- TLS, using either the host's own certificate or a generated local CA,
  with a guide for trusting it on clients;
- the users file, and nightly PostgreSQL backups to storage;
- an upgrade guide (pull, rebuild, migrate) and a restore guide.

Done when: a demo brings a clean Docker host from nothing to a fetch through
the edge, by following the guide, and an upgrade keeps the data.

*As built:* `deploy/selfhost/` (README.md there), run with `airlock.sh`;
`make demo M=f0` (demo/mf0.sh) checks it end to end. Two choices worth
knowing:

- The edge serves plain HTTP behind the proxy. The control plane keeps
  TLS, with the bundle's own CA, because the edge only sends its token
  over HTTPS. The proxy trusts that CA for the hop to the control plane.
- `trusted_proxies` (new edge setting) is empty by default, and should name
  the proxy exactly.

The control plane's image now also carries `airlockctl`, for
`airlock.sh ctl`.

The bundle's `forgejo` profile (on by default) adds Forgejo 17 and one
runner, whose jobs run in a Docker daemon of their own. The F0 demo
checks that a workflow on it fetches through Airlock and is recorded in
the ledger.

### F1: dogfooding

- This machine's Go module downloads for this repository go through the
  trial Airlock (`GOPROXY` and `.netrc`, as `airlockctl ci env` sets them),
  in everyday development.
- A copy of this repository on Forgejo runs its CI through Airlock (Go, and
  the e2e client images' npm, PyPI, Cargo and RubyGems), with Renovate.
- GitHub CI is unchanged. PR CI stays on the fixture registry
  (ARCH-TEST-2).

### F2: real-world clones

`test/field/`: a list of pinned commits of real projects, about two per
ecosystem, each installed twice: through Airlock, and directly. For each
project it reports:

- whether the resolved versions and artifact hashes match the direct
  install;
- every refusal, with the reason Airlock gave;
- the time Airlock added.

Differences become notes in docs/ecosystems.md, or issues here. Nothing is
filed upstream without the owner.

### F3: long-running

About five real projects are imported (not mirrored) into the trial Forgejo,
with Renovate using Airlock as its registry, and CI through Airlock. The
policy is realistic:

- a cooldown on new releases;
- approval for new major versions;
- denial of versions with critical vulnerabilities.

It runs for 4–8 weeks. A weekly report draws on the M9a reports (pending
age, blocked fetches, drift, exposure) and on what Renovate's PRs ran into,
including whether Renovate respects the cooldown.

## Not in the trial

Published images, Cloud Run, an edge on the internet, OIDC sign-in.
