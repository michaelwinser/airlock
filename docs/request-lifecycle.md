# The lifecycle of a package request

What happens between a package client asking Airlock for something and
getting an answer. This covers what is checked, where, and when; what is
decided in real time and what was decided in advance; how versions are
chosen; and what the client is told when it is refused.

This is the as-built account (through M7). DESIGN.md §4.2, §6 and §7 hold
the design and its history; where they differ, this document and the
"as built" notes in DESIGN.md describe the code.

## The short version

- **Airlock never picks versions.** The client's resolver (npm, pip, Go,
  Cargo, Bundler) does. Airlock decides which versions the resolver can see
  and which files it may download.
- **Almost everything is decided before the request arrives.** The control
  plane decides every version it knows about in the background, and sends
  the results to each edge in a signed snapshot. A request is then a
  lookup, not an evaluation.
- **Evaluation in real time happens only on the first fetch of a file**
  (admission, a cache miss), and only against what the edge holds locally.
  The edge never calls the control plane while a client waits
  (ARCH-PLANE-1).
- **Every refusal says why and what to do next** (ARCH-API-9), and
  `airlockctl why <purl>@<version>` reconstructs it in full. Not every
  client shows the message (see "What the client sees").

## The parts involved

```
package client ──► airlock-edge ──► engine (git-pkgs/proxy) ──► public registry
                   │   gateway           │ cache, denylist, cooldown
                   │   admission ◄───────┘ (asked on every cache miss)
                   │   scanners (optional, called by admission)
                   │   snapshot sync ◄──── airlock-cp (polled every 10 s)
                   └── shipper ──────────► airlock-cp (usage events)
```

- **The gateway** (`internal/edge/gateway`) is the front door: identity,
  allowed paths, the request log.
- **The engine** holds the cache and enforces the **denylist** and the
  **cooldown**, which the edge renders into its configuration from the
  snapshot (`internal/edge/engineconf`).
- **Admission** (`internal/edge/admission`) is asked by the engine about
  every file it does not yet have, before it keeps it.
- **The control plane** decides versions in the background, as jobs
  (DESIGN §4.3 and §6.4), and publishes the snapshot.

## Step 1: the gateway

For every request, in this order (`gateway.serve`):

| Check | Refused with | Client is told |
|---|---|---|
| The path is under `/npm/`, `/pypi/`, `/go/`, `/cargo/` or `/gem/` | 404 | Airlock serves no packages at this path; the prefixes; `airlockctl setup` |
| The method is GET or HEAD | 405 | Downloads only; publishing goes through the first-party registry |
| The credentials name a project (`<project>` or `<project>~<build>`) | 401 (403 for npm) | The request does not say which project it is for, or the identity is invalid; `airlockctl setup <ecosystem> --project <project>` |
| The project is registered, if the org requires it (`airlockctl settings`) | 403 | Project "x" is not registered; check for a typo, or `airlockctl project create x` |

The project check answers from the edge's last snapshot, never by asking
the control plane. Each refusal carries a request ID, also in the
`X-Airlock-Request` response header. The edge's request log
(`make requests`) has the same ID and the outcome.

A request that passes has its credentials stripped and is forwarded to the
engine with the request ID and the principal (the project and build). The
gateway does not look at policy: that is the engine's and admission's job.

If the engine cannot be reached, the client gets 502 "the package service
behind airlock is unavailable; retry shortly". This fails closed.

## Step 2: metadata requests (which versions exist)

A metadata request asks a registry what versions of a package exist: the
npm packument, the PyPI simple index, Go's `@v/list`, Cargo's index, the
RubyGems `/info` file. The engine answers it from upstream or its cache,
and changes the answer first:

- **Denied and pending versions are left out**, so the resolver picks the
  newest version that is allowed. That holds for npm, PyPI and Cargo. **Go
  and RubyGems still list them** (engine gap U6). If a resolver picks one,
  its download is refused in step 3 with the reason.
- **Versions younger than the cooldown are left out** (enforce
  `require: {age: …}` rules), unless an approval or a waiver lifts it for
  that version or package. All five ecosystems do this.

Nothing is evaluated here: the denylist and the cooldown are already in
the engine's configuration. Metadata requests are in the edge's request
log but not in the usage ledger; a daily summary of them is planned.

**Resolution, then, is the client's own.** It runs against the filtered
list: a range like `^1.0.0` picks the newest acceptable 1.x. A lockfile
that pins an exact version bypasses resolution. It then gets that version
or a refusal at download, never a substitute.

## Step 3: artifact requests (downloading a file)

### Already cached (the usual case)

The engine checks its denylist. If the version is on it, the client gets
403 "package version blocked by denylist: <purl> (reason: …)". The
reason names the rule, the advisory where there is one, the decision ID,
and `airlockctl why`. Otherwise the cached file is served.

This is how a version denied *after* it was cached stops being served
(revocation): the next snapshot puts it on the denylist, within about 60
seconds. The cached bytes are kept, so lifting the denial takes effect as
quickly.

Gap: PyPI serves a cached file in cooldown by its direct URL (U7), so a
lockfile pinning it still installs. The others refuse or 404 a version in
cooldown.

### Not cached yet (admission)

The engine downloads the file from the registry, holds it in staging, and
asks admission. Admission decides from the edge's snapshot, in this order
(`admission.Decide`):

1. **No policy applied:** allow. Airlock then behaves as a plain proxy,
   apart from any scanners.
2. **The version is denied or pending** in the snapshot: refuse, with the
   decision's reason.
3. **The admission-stage rules**, evaluated now against the facts the
   edge has: the package's name, version and ecosystem, and the advisories
   the snapshot's advisory index lists for it. That index is how a
   malicious package nobody has fetched before is caught (`MAL-` rules).
   An approval or a waiver in the snapshot counts here.
   - An enforce **deny** rule matches: refuse, "denied by policy: rule …
     (advisory …); details: airlockctl why …".
   - An enforce **require approval** rule applies and nothing satisfies it:
     refuse, "pending approval: rule …; approval has been requested: an
     approver runs airlockctl approve …, then try again".
   - Monitor rules never refuse; the control plane records what they would
     have done.
4. **The snapshot is stale**, because the control plane has not answered
   for over 60 s (`snapshot.stale_after`). If the policy fails closed (the
   default), refuse: "the control plane has not answered … try again in a
   few minutes". If it fails open, allow and log a warning.
5. **Scanners** (`admission.scanners`, M7), only if steps 1–4 allowed. Each
   configured scanner is sent the request and fetches the file itself;
   they run concurrently. Any scanner that refuses fails the file: "scanner
   x refused …: <reason> … airlockctl why …". So does one that errors or
   times out: "could not scan …, and scanning fails closed … try again".
6. Otherwise **allow**.

The engine keeps the file only if admission allowed it. A refusal reaches
the client as 403 "artifact blocked by security scan: <admission's
reason>". This wording is the engine's and covers policy refusals too.
Nothing is cached, so the next request goes through admission again.

Admission then tells the control plane what it did, through the shipper
(an admission notice; scan verdicts too). The control plane records a
durable decision for the version, and opens the approval request a pending
refusal promised.

What admission does **not** know, so cannot use: who is asking (the
engine's scanner contract carries no identity, so rules are org-wide),
the version's publish time, VEX statements, and anything else only the
control plane has. Rules that need those facts take effect through the
background decision and the denylist, typically within a minute.

## Step 4: after the response

The gateway records every request in the edge's request log. The shipper
joins each download that was forwarded to the engine with the engine's log line (cache hit or miss), spools
it to disk and ships it to the control plane. This never delays the
response. The usage ledger (`airlockctl package users`, `usage`,
`build show`) is built from these records, typically within 30 seconds.

## What is decided in the background

The control plane decides a version again whenever something it depends
on changes. Each change queues a job, and the result reaches edges in the
next snapshot:

- a new version is seen (fetched, declared in a lockfile, or found in
  release data before anyone asks for it);
- a policy is applied or deleted;
- an advisory or finding arrives or is withdrawn, from OSV, Dependency-Track
  or an imported file;
- an approval, denial, waiver (or its expiry), VEX statement or scan verdict
  is recorded;
- a publish time is learned.

Decisions are `allowed`, `pending` or `denied`, combined as deny, then an
unsatisfied requirement, then allow (DESIGN §7.3). Denied and pending
versions go on the denylist. Age rules become the cooldown. Every change
is kept with its cause (`airlockctl decision show`) and sent as a
`decision.changed` webhook.

| Evaluated | Where | When |
|---|---|---|
| Identity, path, method, registered project | Gateway | Every request, from the snapshot |
| Denied and pending versions | Engine denylist | Every request, rendered from the snapshot |
| Cooldown | Engine | Every request, rendered from the snapshot |
| Admission rules (deny, require approval) against the advisory index | Admission | First fetch of a file only |
| Scanners | Admission | First fetch of a file only (and rescans the policy asks for) |
| Control plane unreachable (fail mode) | Admission | First fetch of a file only |
| Everything else: continuous-stage rules, publish time, VEX, findings, approvals, waivers, scan validity | Control plane jobs | When a fact changes; reaches edges within about 60 s |

## What the client sees

Airlock writes the reason and the next step into every refusal. Whether a
developer reads it depends on the client (checked by e2e tests,
[ecosystems.md](ecosystems.md) "Capabilities"):

| Client | Shows Airlock's message |
|---|---|
| npm | Yes: the 403's JSON `error` |
| Go | Yes: "server response: …" |
| Cargo | Yes: the body, after "got 401/403" |
| pip | **No**: "from versions: none" |
| Bundler | **No**: "Authentication is required" or "Access token could not be authenticated" |

Where the client hides it, the developer or an operator can still find it:

- `airlockctl why <purl>@<version>` shows the decision and its history, the
  rules that matched in each mode with their evidence, any cooldown and
  when it ends, approvals, waivers, scans and rescans;
- `make requests`, or the edge's request log in production, has each
  request's ID and outcome.

## Where to change what

| To change | See |
|---|---|
| Rules, fail mode, cooldown | Policy documents, DESIGN §7.4–7.6; `deploy/examples/policy/starter.yaml` |
| Snapshot timing, admission timeout, scanners | [configuration.md](configuration.md), `snapshot.*` and `admission.*` |
| Registered projects only | `airlockctl settings` |
| Per-ecosystem client behaviour and gaps | [ecosystems.md](ecosystems.md); engine gaps in [engine.md](engine.md) |
