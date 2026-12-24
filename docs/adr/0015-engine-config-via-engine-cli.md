# ADR-0015: Apply engine configuration with the engine's own CLI, shipped in the edge image

- **Status:** Accepted
- **Date:** 2026-12-24
- **Design reference:** DESIGN.md §4.1, §4.2 (sync), §8.3; ARCH-ENG-1, ARCH-ENG-5

## Context

From M4 the edge enforces decisions through the engine: it renders the engine's denylist, cooldown and scanner registration from the snapshot, applies them without a restart, and must know whether the engine accepted them (ROADMAP M4). The engine (v0.13.0) offers three documented ways to apply a changed configuration file:

- `SIGHUP` to the `serve` process. It reports a rejected file only in the engine's own log.
- `proxy reload` over a control socket (`--control-socket`). It exits non-zero if the server rejects the file, and the current settings stay in effect.
- `proxy status` over the same socket reports the running denylist and cooldown-exemption entry counts.

`proxy config test` validates a file offline, without the database. The control socket's wire protocol is not documented, so Airlock must not speak it itself.

The edge and the engine run as separate containers (compose) or containers in one pod (Kubernetes). `scanning.*` is read only at start, so the edge's scanner registration must be in the file the engine starts with.

## Decision

- The engine starts with `-config <shared>/engine.yaml` and `--control-socket <shared>/control.sock`, on a volume shared with the edge and private to the engine's account (uid 1000, which the edge already runs as).
- The edge image carries the `proxy` binary copied unmodified from the pinned engine image (`third_party/engine/VERSION`), and runs it only as a separate command: `proxy config test` before writing a file, `proxy reload` to apply it, and `proxy status` to check the entry counts. ARCH-ENG-1 lists the reload command as an allowed interface.
- The file is the operator's base file (storage, upstreams, auth: `engine.base_config`) with the rendered `denylist`, `cooldown` and `scanning` sections. Nothing else writes it (ARCH-ENG-5).
- Before the engine starts, `airlock-edge render-engine-config` (a subcommand of the existing binary) writes the first file from the last good snapshot on disk, or from an empty one. The engine's service waits for it.
- A file the engine rejects is kept beside the live one for diagnosis, the edge keeps serving with the settings in effect, and the failure shows in the edge's metrics and `airlockctl status` (edge heartbeat, later) until a snapshot renders cleanly.

## Alternatives considered

- **SIGHUP across a shared PID namespace.** No acceptance signal: the edge cannot tell an applied file from a rejected one, which the roadmap requires.
- **Speaking the control socket protocol from Go.** Undocumented, so it would be re-implemented from engine source (ARCH-ENG-2).
- **A dynamic denylist source in the engine (U3).** The right long-term answer, still to be proposed upstream. Until then this is the workaround (ARCH-ENG-6).

## Consequences

- The edge image contains a GPL-3.0 program, unmodified, as a separate executable. The image's notice file names it and its source (the pinned upstream tag). Airlock's own code stays MIT.
- The edge image must be rebuilt when the engine pin changes; CI builds it from the same `VERSION` file.
- DESIGN §4.2 (sync) and §8.3, `docs/engine.md` (features used, U3 workaround) and `docs/configuration.md` change with the implementation.
