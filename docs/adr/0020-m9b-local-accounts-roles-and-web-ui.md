# ADR-0020: M9b: local accounts and roles first, OIDC later; the web UI as an API client

- **Status:** Accepted
- **Date:** 2026-12-25
- **Design reference:** DESIGN.md §4.5, §10 (Security); ADR-0019; ARCH-PLANE-5, ARCH-SEC-1, ARCH-SEC-6

## Context

M9b is the web UI (FR-9.4, FR-9.5) with sign-in and roles for people. ADR-0019 left the sign-in method to be chosen when M9b started. OIDC needs a provider set up for each deployment (for Google, a Cloud project and OAuth client), and until now every API caller has been the admin token or an edge. Approvals record a name the caller asserts (`by`), and nothing checks that the approver belongs to the group the rule names.

## Decision

The owner decided (2026-12-25) to build M9b on local accounts and to move OIDC to a later milestone:

1. **Local accounts.** People sign in with a name and password from a users file (`auth.users_file`): each user has a bcrypt password hash and a list of roles. The roles are DESIGN §10's: `viewer`, `developer`, `approver:<group>`, `policy-admin` and `admin`. `airlockctl auth hash-password` writes a hash; nothing stores a plain password. The file is read again when it changes, so removing a user or a role takes effect without a restart. A single shared password is not offered: an approval must say who approved.
2. **Sessions.** Signing in (`POST /v1/sessions`) returns a session token (`als_…`), which is kept hashed in `identity.sessions` with an expiry (`auth.session_ttl`, default 12h), and can be ended (`DELETE /v1/sessions/current`). Sessions live in PostgreSQL rather than in a signed cookie so they can be revoked and work across control-plane replicas.
3. **Roles are checked per API operation.** `authorize` gains a table from each operation to the least role it needs. The admin token stays, for automation and the CLI, and acts as `admin`. Edge tokens are unchanged.
4. **Approvals are attributed.** A user who decides an approval is its approver: `by` is their name, and they must hold `approver:<group>` for a group the request names, or `admin`. The admin token keeps today's behaviour (`by` as given).
5. **The web UI is an API client** (ARCH-PLANE-5). It is served by `airlock-cp` under `/ui/` (package `internal/cp/web`, templates embedded) and renders each page from `/v1` calls made with the generated client over an in-process transport, authenticated as the signed-in user's session. It never reads the database. The session token travels in a `Secure`, `HttpOnly`, `SameSite=Strict` cookie, and every form carries a CSRF token tied to the session.
6. **No JavaScript in M9b.** Pages are server-rendered `html/template` and plain forms (post, then redirect). htmx (ADR-9) comes when a page needs partial updates, with its own dependency note.
7. **OIDC moves to M10** (verified identity), whose CI OIDC exchange it sits beside. It will be a second way to obtain the same session, with roles mapped from claims, tested against a fake provider in the repository, as the registries and Dependency-Track are. Pages, roles and approvals do not change when it arrives.

## Alternatives considered

- **OIDC now.** Every deployment, including the owner's, needs a provider set up before anyone can use the UI. Nothing in M9b's scope depends on how people sign in.
- **One fixed password, or HTTP basic auth on every request.** Approvals would lose the approver's identity, and basic auth cannot sign out.
- **Stateless signed-cookie sessions.** No migration, but a session cannot be revoked before it expires, and the key must be shared by replicas.
- **The UI reading the database directly.** Faster to write, but it breaks ARCH-PLANE-5 and duplicates the API's read models.

## Consequences

- ROADMAP: M9b's scope is local accounts, roles and the UI; OIDC moves to M10. DESIGN §4.5 and §10 note the as-built choices.
- New configuration: `auth.users_file` and `auth.session_ttl` (docs/configuration.md). The dev stack sets them through environment variables (N-1 compatibility).
- The public API gains `POST /v1/sessions`, `DELETE /v1/sessions/current` and `GET /v1/me`, additively. Existing callers are unaffected: the admin token keeps every permission it has.
- `golang.org/x/crypto/bcrypt` is used (CODE-DEP-1: `golang.org/x/*`).
