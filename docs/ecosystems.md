# Ecosystems: client behaviour Airlock depends on

What each day-one client actually does, as observed through the edge
gateway. DESIGN §5.2 gives the configuration; this file records the facts
behind it and any gaps (ROADMAP operating rule 8). Update it whenever an
ecosystem's behaviour turns out to differ from what is written here.

Observed 2026-12-23 with node 22 / npm 10, pip 25 (Python 3.13), Go 1.27,
Cargo 1.100 and Bundler 2.6 (Ruby 3.4), over HTTPS with a private CA.

## Capabilities (v1, M4)

What Airlock does for each day-one ecosystem today. "Yes" means an e2e
scenario checks it with the real client (`test/e2e`, named below the
table); "Planned" names the milestone.

| Capability | npm | PyPI (pip) | Go | Cargo | RubyGems (Bundler) |
|---|---|---|---|---|---|
| Names its project on every request, downloads included | Yes | Yes | Yes | Yes, after one unauthenticated `config.json` probe | Yes |
| Shows Airlock's refusal reason and next step | Yes (403 JSON `error`) | **No**: "from versions: none" | Yes ("server response: …") | Yes (the body, after "got 401/403") | **No**: "Authentication is required" (401) or "Access token could not be authenticated" (403) |
| Download classified to a package URL and version | Yes | Yes | Yes | Yes | Yes |
| In the usage ledger within 30 s (`airlockctl package users`) | Yes | Yes | Yes | Yes | Yes |
| Cache hit or miss recorded per download | Yes | Yes | Yes | Yes | Yes |
| Unregistered project refused (`require-registered-project`) | Yes | Yes, but see "Shows the reason" | Yes | Yes | Yes, but see "Shows the reason" |
| Denied version refused with its reason (403) | Yes | Yes | Yes | Yes | Yes |
| Denied versions hidden in metadata, so the resolver picks the previous one | Yes | Yes | **No**: listed, and the download refused with 403 (U6) | Yes | **No**: listed, and the download refused with 403 (U6) |
| Versions in cooldown hidden (enforce `require: {age}`), so the resolver picks an older one | Yes (tarball 404 "version not found") | Yes (left out of the simple index), but a cached file is still served by its URL, so a lockfile pinning it still installs | Yes (left out of `@v/list`; `@latest` names the older one; the version itself 403 "version is in cooldown: …") | Yes (download 404) | Yes (left out of `/info`; download 404) |

Checked by `TestMalwareIsRefused` (the two denied-version rows: npm,
pip and cargo, asked for any 1.x while 1.1.0 is denied, install 1.0.0),
`TestCooldown`, `TestInstallWithIdentity` (identity, classification, the
ledger, cache hits), `TestInstallWithoutIdentityIsRefused` (refusals) and
`TestTypoIsRefusedWhenRegistrationIsRequired` with the 2026-12-23 run of
each client against an unregistered project (the refusal row). Where a
client hides the reason, the edge's request log (`make requests`) has it,
with the outcome (`no_identity`, `invalid_identity`, `unregistered_project`)
and the request ID.

## Identity on the wire

| Client | Credential the gateway sees | Sent on artifact downloads? | Notes |
|---|---|---|---|
| npm | `Authorization: Bearer <identity>` from `//host/npm/:_authToken`, in `.npmrc` or the file `NPM_CONFIG_USERCONFIG` names | Yes: tarball URLs are under the same `/npm/` prefix after the engine's rewrite. | Sends its token unprompted. Replaces the body of any 401 with a canned "incorrect or missing password" message, but shows the `error` field of a 403's JSON body, so the gateway refuses npm with a 403 and JSON. |
| pip | Basic, username = identity, from userinfo in `index-url` | Yes: pip reuses the index's credentials for files on the same host. | pip percent-decodes userinfo, so `team-a%2Fapi` arrives as `team-a/api`. **A refused index page looks like a missing package**: pip prints `from versions: none` and shows neither status nor body. `pip install -vvv` shows `401 Client Error ... - skipping`; the edge request log has the reason. |
| Go | Basic from `.netrc` (or the file `NETRC` names), or from userinfo in `GOPROXY` | Yes: `.info`, `.mod`, `.zip` and `list` all carry it. | **HTTPS only.** Go refuses to send credentials over plain HTTP, from `.netrc` or from userinfo in `GOPROXY`. The `.netrc` `machine` must include the port when it is not 443 (`machine airlock.example:8443`); Go looks credentials up by host:port. Over HTTPS, userinfo in `GOPROXY` works too (`https://p~b:x@airlock.example/go`). Go prints the error body ("server response: …"). |
| Cargo | `Authorization: <identity>` (no scheme) from `CARGO_REGISTRIES_<NAME>_TOKEN` | Yes, once `config.json` says `auth-required: true`; the gateway adds that. | Cargo fetches `config.json` **without** credentials first and retries with its token only after a 401 with `WWW-Authenticate`. With no token configured it says ``no token found for `airlock` ``; with no credential provider configured at all, only that "authenticated registries require a credential-provider", so `airlockctl ci env --anonymous` still sets the provider. Source replacement (`[source.crates-io] replace-with`) cannot be set by environment variables, only in a config file. Needs `[registry] global-credential-providers = ["cargo:token"]` and both `[source.airlock]` and `[registries.airlock]` pointing at the index. |
| Bundler | Basic from `bundle config set --global <source-url> <identity>:x`, which also works for a mirror's URL | Yes: gem downloads are on the same host. | A `mirror.https://rubygems.org` setting sends a Gemfile's rubygems.org source to the edge. `BUNDLE_USER_CONFIG` names an alternative to `~/.bundle/config`. With no credentials it says `Authentication is required for <host>` and how to set them. A 403 (an unregistered project) shows as `Access token could not be authenticated for <source>` with no body. |

A credential value is percent-decoded once by the gateway, so the same
identity can be written either way in any client.

## What a request fetched

The edge classifies every request from its path (`internal/edge/classify`,
one package per ecosystem) and writes the result into the request log.

| Ecosystem | Artifact paths | Package URL rules |
|---|---|---|
| npm | `<name>/-/<base>-<version>.tgz` | Scope kept, `@` encoded (`pkg:npm/%40types/node`); case kept (old names such as `JSONStream` have capitals). |
| PyPI | `packages/.../<file>`: wheels, sdists (`.tar.gz`, `.zip`, ...), eggs | Name normalized per PEP 503 (`Django` and `django` are one package; `zope.interface` becomes `zope-interface`). Wheels give name and version exactly; for sdists the version follows the last `-`. `<file>.metadata` (PEP 658) is metadata. |
| Go | `<module>/@v/<version>.zip` | Module path and version case-decoded (`!b` is `B`) and checked with `golang.org/x/mod`; `.info`, `.mod`, `list` and `@latest` are metadata; checksum database paths are `other`. |
| Cargo | `crates/<name>/<version>/download` | Index entries (`it/oa/itoa`) are metadata and lowercase; a download keeps the crate's published name. |
| RubyGems | `gems/<name>-<version>[-<platform>].gem` | The version is the first `-`-separated segment, after the first, that starts with a digit, so the platform (`x86_64-linux`) stays in the file name, not the package URL. A gem name with a later segment that starts with a digit (`foo-2fa`) would be misread as a shorter name. |

## Gaps

- **Writes:** the gateway admits only GET and HEAD. `npm audit` (a POST)
  fails with a 405 and npm carries on with the install; publishing is out
  of scope (first-party packages arrive through Forgejo, M8).
