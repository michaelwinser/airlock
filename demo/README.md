# Milestone demos

Each roadmap milestone has a demo script you run to accept it, without
reading any code. The script explains what the milestone promises, then does
it in front of you with the real tools: package managers, and later
`airlockctl`, the API and the web UI. It checks each claim as it goes, and
ends with a summary of every check.

```sh
make demo M=0              # or: demo/m0.sh
```

You need Docker and Go. Each demo takes a few minutes; most of that is
starting containers.

## Reading the output

- **Narration** (plain text) says what is about to happen and why it matters.
- **`$ …` lines** are what is actually being run. The dimmed text under them
  is that command's own output.
- **✔ / ✘ lines** are checks. Each states what it verified and the evidence,
  e.g. `served from the proxy's cache (cache hits: 0 → 1)`.
- **The summary** lists every check. A milestone is ready to accept when it
  ends with `all N checks passed`. Any ✘ makes the script exit with an error.

When it finishes, the stack is left running and the demo suggests things to
try by hand. `make requests` follows Airlock's request log (who fetched
what) while you do. `make down` stops it; `make reset` also deletes its data.

## Options

| Variable | Default | Effect |
|---|---|---|
| `DEMO_UPSTREAM` | `public` | `public`: fetch real packages from npmjs, PyPI, proxy.golang.org, crates.io and rubygems.org. `fixtures`: use synthetic packages from `test/fixtureregistry`, offline. CI uses `fixtures`. |
| `DEMO_PAUSE` | `0` | `1` stops after each step until you press Enter. |
| `NO_COLOR` | unset | Set to turn colour off. |

The settings worth changing, such as which packages to install, are at the
top of each script under "Settings you can edit". Changing them is a good way
to convince yourself the demo is not staged.

**Each demo starts by deleting the dev stack's data** (`make reset`) so it
runs from a known clean state.

## Demos

| Milestone | Script | Shows |
|---|---|---|
| M0 | [m0.sh](m0.sh) | npm, pip, go, cargo and bundler install through the proxy; the first install is fetched upstream, a second from a fresh container is served from cache. |
| M1 | [m1.sh](m1.sh) | A fetch that names no project is refused with an explanation; `airlockctl setup` and `ci env` write the client configuration; each client names its project and build; every request, package downloads included, is in the request log with who made it; the proxy's admin pages are hidden; the anonymous rollout switch. |
| M2 | [m2.sh](m2.sh) | The control plane is up and knows the edge; after each client installs, `airlockctl package users` lists the project and build within 30 s; a project's usage and one build's contents; with the control plane stopped, installs still work and, once it is back, nothing is lost or doubled; with `require-registered-project` on, a misspelled project is refused within 60 s, also by an edge restarted with no control plane; a download from a new network is flagged; retention settings. |
| M3 | [m3.sh](m3.sh) | OSV advisories sync for all five ecosystems; after a build installs a known-vulnerable version in each, `airlockctl vulns` lists them for the project and for the build (with the fixing version, by severity, as CSV); `advisory affected` lists the project. Then, on fixtures (the public run restarts the stack for this), a newly published advisory becomes a critical finding and a `finding.created` webhook within one sync cycle, and withdrawing it resolves the finding and sends `finding.resolved`. With real registries the first OSV sync downloads about 290 MB. |

## For contributors

ROADMAP operating rule 9 and ARCH-TEST-6 define the rules; in short:

- Start the milestone's demo with its first slice, and extend it as the
  milestone grows. A milestone is not done until its demo passes.
- Drive only real interfaces. Never call test helpers or read the database
  directly; if a claim cannot be shown through an interface, that is a
  missing feature.
- Every claim the narration makes is backed by a `check`. Print evidence
  (counts, IDs, versions) in the check text.
- Keep the earlier demos passing; CI runs them all on fixtures.
- Demos are bash, built on [lib.sh](lib.sh) (`banner`, `step`, `say`, `note`,
  `show`, `cmd`, `check`, `summary`) and [stack.sh](stack.sh) (reaching the
  stack, `install` with a real client, reading the request log), because they are meant to be read and
  edited by a person. They must stay thin: anything with logic belongs in
  Go, behind `airlockctl` or the API, where the demo can show it.
  They must run on the bash 3.2 that ships with macOS.
