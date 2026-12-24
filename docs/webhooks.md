# Outbound webhooks (v1)

Airlock POSTs an event to `webhooks.url` (docs/configuration.md) when a
vulnerability finding changes, when an approval request is opened or
decided, and when a waiver is added, revoked, about to expire or expired.
v1 is ROADMAP M3's: one endpoint and no signing; M6 adds the approval and
waiver events. M7 generalizes it to every event type, with signatures.
Receivers must ignore event types they do not know.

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
`Waiver`.

## Delivery

- **Headers:** `Content-Type: application/json`, `Airlock-Event` (the type)
  and `Airlock-Delivery` (the event ID).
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

With `webhooks.url` unset, nothing is queued. Deliveries already queued
when it is unset stay queued until it is set again.

## Trying it

The fixtures stack (`make up`) points `webhooks.url` at a receiver in
`test/fixtureregistry`. `make webhooks` prints what it got, as a JSON
array of `{event, delivery, body}`, oldest first.
