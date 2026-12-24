# Outbound webhooks

Airlock POSTs an event to each configured endpoint (docs/configuration.md,
`webhooks.*`) when a vulnerability finding changes, when an approval
request is opened or decided, when a waiver is added, revoked, about to
expire or expired, and when a version's decision changes state. Each
endpoint can choose the events it wants, and deliveries to an endpoint
with a secret are signed per [Standard Webhooks](https://www.standardwebhooks.com/).
Receivers must ignore event types they do not know.

## Endpoints

`webhooks.url` is one endpoint, named `default`, that wants every event;
`webhooks.secret` signs it. `webhooks.endpoints` (YAML only) adds more:

```yaml
webhooks:
  url: https://hooks.example/airlock?token=…
  secret: whsec_…               # echo whsec_$(openssl rand -base64 32)
  endpoints:
    - name: security
      url: https://sec.example/hooks/airlock
      secret: whsec_…
      events: [finding.*, approval.requested, waiver.expiring]
```

`events` takes exact types, prefixes such as `finding.*`, or `*`; without
it the endpoint wants everything. An event goes to every endpoint that
wants it, as a delivery of its own with its own retries.

## Events

| Type | When |
|---|---|
| `finding.created` | A vulnerability affects a version the catalog has: a new advisory, a changed one, or a new version of a package. Also sent when a resolved finding opens again. |
| `finding.resolved` | It no longer does: every advisory of it was withdrawn (`resolved_reason: withdrawn`) or no longer names the version (`not_affected`). |
| `approval.requested` | A version waits for approval: an approval rule made its decision pending, or someone asked for it (`airlockctl request`). Once per version. |
| `approval.decided` | An approver approved or denied it (`airlockctl approve|deny`). Sent again if they change their answer. |
| `waiver.added` | A waiver was put in force (`airlockctl waiver add`). |
| `waiver.revoked` | It was taken out of force (`airlockctl waiver revoke`). |
| `waiver.expiring` | It expires within 7 days. Once per waiver. |
| `waiver.expired` | It expired: the versions it covered are decided again, as the policy says. |
| `decision.changed` | A version's effective state changed (`allowed`, `pending`, `denied`): a policy was applied or deleted, an advisory changed, an approval or waiver took effect or ended. Also sent for a first decision that is not `allowed`. Not sent for a first `allowed` decision, or when only the monitor-mode (shadow) state changed. Applying a policy can send one per version it changes. |
| `scan.verdict` | An artifact scanner gave a verdict on an artifact admission had it scan (DESIGN §7.6): `pass`, `fail` (it refused the artifact) or `error` (no usable answer; the artifact was refused, failing closed). One per scanner per scan; a refused artifact is not cached, so each fetch of it is scanned, and sends one, again. |

A finding is one vulnerability, however many advisories report it (docs/api.md,
"Vulnerabilities"): a second advisory with the same CVE adds to the finding's
`also_known_as` and sends nothing, and withdrawing one of two sends nothing
either.

The body is the API's `WebhookEvent` (`api/openapi.yaml`). Its `finding` is
the API's `Finding`, as `GET /v1/findings` showed it when the change
happened:

```json
{
  "id": "evt_01KD…",
  "type": "finding.created",
  "occurred_at": "2026-12-23T12:00:10Z",
  "finding": {
    "id": "fnd_01KD…",
    "advisory": {"id": "GO-2020-0015", "summary": "Infinite loop when decoding some inputs in golang.org/x/text",
                 "severity": "high", "aliases": ["CVE-2020-14040"], "modified_at": "…", "published_at": "…"},
    "purl": "pkg:golang/golang.org/x/text",
    "version": "v0.0.0-20170915032832-14c0d48ead0c",
    "summary": "Infinite loop when decoding some inputs in golang.org/x/text",
    "also_known_as": ["CVE-2020-14040", "GHSA-5rcv-m4m3-hfh7"],
    "fixed_in": "v0.3.3",
    "state": "open",
    "first_seen_at": "2026-12-23T12:00:10Z"
  }
}
```

To see which projects used the version, call `GET /v1/advisories/{id}`
(or run `airlockctl advisory affected <id>`), with any of its IDs.

An approval event carries `approval`, the API's `ApprovalRequest`, instead
of `finding`:

```json
{
  "id": "evt_01KD…",
  "type": "approval.requested",
  "occurred_at": "2026-12-24T12:00:10Z",
  "approval": {
    "id": "apr_01KD…",
    "purl": "pkg:npm/left-pad@1.3.1",
    "state": "open",
    "rules": ["org/new-packages"],
    "groups": ["security"],
    "opened_at": "2026-12-24T12:00:10Z"
  }
}
```

Approve or deny it with `airlockctl approve|deny <purl> --as <name>`, or
`POST /v1/approvals:decide`. A waiver event carries `waiver`, the API's
`Waiver`. A decision event carries `decision`, the API's `DecisionChange`:

```json
{
  "id": "evt_01KD…",
  "type": "decision.changed",
  "occurred_at": "2026-12-24T12:00:10Z",
  "decision": {
    "purl": "pkg:npm/left-pad@1.3.1",
    "previous_state": "allowed",
    "state": "denied",
    "cause": "policy changed",
    "rules": ["org/deny-flagged"]
  }
}
```

`airlockctl why <purl>` says the rest: the evidence, and the history.

A scan event carries `scan`, the API's `ScanVerdict`:

```json
{
  "id": "evt_01KD…",
  "type": "scan.verdict",
  "occurred_at": "2026-12-24T12:00:11Z",
  "scan": {
    "id": "01KD…",
    "purl": "pkg:npm/left-pad@1.3.1",
    "scanner": "clamav",
    "outcome": "fail",
    "reason": "Eicar-Test-Signature FOUND",
    "findings": [{"severity": "critical", "title": "Eicar-Test-Signature"}],
    "filename": "left-pad-1.3.1.tgz",
    "edge_id": "01KC…",
    "at": "2026-12-24T12:00:11Z"
  }
}
```

## Delivery

- **Headers:** `Content-Type: application/json`, `Airlock-Event` (the type),
  and `Airlock-Delivery` and `webhook-id` (the event ID).
- **Signature:** to an endpoint with a secret, `webhook-timestamp` (Unix
  seconds, when the attempt was made) and `webhook-signature`: `v1,` and the
  base64 HMAC-SHA256, keyed with the secret's base64-decoded part, of
  `<webhook-id>.<webhook-timestamp>.<body>`. The Standard Webhooks libraries
  verify it; refuse a timestamp more than five minutes old. Without a
  secret, deliveries are unsigned.
- **Success:** any 2xx answer. Redirects are not followed, so a 3xx counts
  as a failure.
- **Retries:** failures are tried again, from 30 seconds apart doubling to
  an hour, up to 10 attempts (about 8.5 hours). After that the delivery is
  dead: `airlockctl status` counts it under `webhook.deliver`, and the
  control plane's log has the error. Each attempt times out after 30 s.
- **At least once:** a receiver can see an event twice. Deduplicate by
  `Airlock-Delivery`, which stays the same on every retry.
- **Order:** not guaranteed. Use `occurred_at`, or read the finding's
  current state from the API.
- **When:** in the transaction that changes the finding. An event goes out
  if and only if the change is committed.

With no endpoint configured, nothing is queued. A delivery to an endpoint
that is no longer configured fails, and is retried, until the endpoint is
configured again or the delivery runs out of attempts. Deliveries queued
before M7 go to `default`.

## Trying it

The fixtures stack (`make up`) points `webhooks.url` at a receiver in
`test/fixtureregistry`, signed with the development secret in
`compose.fixtures.yaml`. `make webhooks` prints what it got, oldest first:
each event's headers, its body, and `raw`, the body as sent.
