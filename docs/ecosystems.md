# Ecosystems: client behaviour Airlock depends on

What each day-one client actually does, as observed through the edge
gateway. DESIGN §5.2 gives the configuration; this file records the facts
behind it and any gaps (ROADMAP operating rule 8). Update it whenever an
ecosystem's behaviour turns out to differ from what is written here.

Observed 2026-12-23 with node 22 / npm 10, pip 25 (Python 3.13), Go 1.27,
Cargo 1.100 and Bundler 2.6 (Ruby 3.4), over HTTPS with a private CA.

## Identity on the wire

| Client | Credential the gateway sees | Sent on artifact downloads? | Notes |
|---|---|---|---|
| npm | `Authorization: Bearer <identity>` from `//host/npm/:_authToken` | Yes: tarball URLs are under the same `/npm/` prefix after the engine's rewrite. | Shows the `error` field of a JSON error body, so the gateway answers npm with JSON. |
| pip | Basic, username = identity, from userinfo in `index-url` | Yes: pip reuses the index's credentials for files on the same host. | pip percent-decodes userinfo, so `team-a%2Fapi` arrives as `team-a/api`. pip does not show error bodies. |
| Go | Basic from `.netrc` | Yes: `.info`, `.mod`, `.zip` and `list` all carry it. | **HTTPS only.** Go refuses to send credentials over plain HTTP, from `.netrc` or from userinfo in `GOPROXY`. The `.netrc` `machine` must include the port when it is not 443 (`machine airlock.example:8443`); Go looks credentials up by host:port. Go prints the error body ("server response: …"). |
| Cargo | `Authorization: <identity>` (no scheme) from `CARGO_REGISTRIES_<NAME>_TOKEN` | Yes, once `config.json` says `auth-required: true`; the gateway adds that. | Cargo fetches `config.json` **without** credentials first and retries with its token only after a 401 with `WWW-Authenticate`. Needs `[registry] global-credential-providers = ["cargo:token"]` and both `[source.airlock]` and `[registries.airlock]` pointing at the index. |
| Bundler | Basic from `bundle config set --global <source-url> <identity>:x` | Yes: gem downloads are on the same host. | |

A credential value is percent-decoded once by the gateway, so the same
identity can be written either way in any client.

## Gaps

- **Writes:** the gateway admits only GET and HEAD. `npm audit` (a POST)
  fails with a 405 and npm carries on with the install; publishing is out
  of scope (first-party packages arrive through Forgejo, M8).
