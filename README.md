# Airlock

Airlock is a policy-governed package repository for a development organization. Every package your builds use is fetched through Airlock, cached, attributed to the project and build that used it, checked against org policy, and continuously re-checked against new vulnerability data.

It is built around the [git-pkgs proxy](https://github.com/git-pkgs/proxy), which handles the registry protocols and caching. Airlock adds identity, a usage ledger, policy (real-time and asynchronous), vulnerability reporting, SBOMs, and integrations with scanners and Forgejo.

**Status:** early development. Planning is complete, and the first milestone (M0) is in progress.

## Documents

| Document | What it covers |
|---|---|
| [docs/PRD.md](docs/PRD.md) | Goals, requirements and scope decisions |
| [docs/DESIGN.md](docs/DESIGN.md) | Architecture, data model and interfaces |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Milestones, each delivering a working system |
| [docs/ARCHITECTURE_STANDARDS.md](docs/ARCHITECTURE_STANDARDS.md) | Structural rules |
| [docs/CODING_STANDARDS.md](docs/CODING_STANDARDS.md) | How code is written |
| [docs/adr/](docs/adr/README.md) | Architecture decision records |
| [docs/engine.md](docs/engine.md) | The engine pin, the engine features used, and workarounds |
| [AGENTS.md](AGENTS.md) | Guide for coding agents |

## Development

Requires Go (the version in `go.mod` is fetched automatically) and Docker.

```
make help      # list targets
make check     # everything CI runs
make build     # binaries into bin/
```

## Licence

MIT. See [LICENSE](LICENSE). The engine is a separate GPL-3.0 program that Airlock runs but does not include.
