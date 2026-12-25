# The ledger archive

Raw usage events (every fetch an edge reported) stay in PostgreSQL for
`ledger.hot` (docs/configuration.md; 0, the default, keeps them there
forever). With it set, the archive sweep, a background job that runs
every 6 hours, moves each calendar month (UTC) that ended more than
`ledger.hot` ago to storage (`storage.url`, ADR-0019) as one Parquet file,
and drops it from PostgreSQL (DESIGN §9.1). Nothing is deleted: the
compact tiers (usage summary, build manifests, daily rollups) keep
answering "who used X?" over all history, and the archive keeps every
event.

## How a month is moved

1. Its events are written, in ID order, to
   `ledger/usage_events/month=YYYY-MM/usage_events-YYYY-MM.parquet`.
2. The file is read back from storage. Its SHA-256 must be that of what
   was written, and its rows must be the events read: the same count, and
   the same IDs in the same order.
3. In one transaction, with the month's partition locked: its events are
   counted again, and must still match. Then the file is recorded in
   `ledger.archive_segments` (rows, bytes, SHA-256, and the hash of the
   IDs), the move is audited as `ledger.archive` by `system`, and the
   partition is dropped.

If any step fails the month stays in PostgreSQL, and the next run starts
it again from step 1. A month already recorded whose partition exists is
never touched: the sweep fails, and says so, until someone looks.

Once `ledger.hot` is set, the control plane refuses events older than it
(edges log the rejection), so a moved month never gets new events. That
is why `ledger.hot` is at least 30 days: an edge's spool must be able to
deliver what it held through an outage.

## File layout

The files form one Hive-partitioned table: DuckDB, Spark or a warehouse
can read them in place, for example

```sql
SELECT purl, version, count(*) FROM read_parquet('archive/ledger/usage_events/*/*.parquet', hive_partitioning = true)
WHERE identity LIKE 'team-a/%' GROUP BY ALL;
```

Columns are only ever added, and added ones are optional. Compression is
zstd; a row group holds up to 100,000 rows.

| Column | Type | |
|---|---|---|
| `id` | string | The event's ULID (the API's `evt_` without the prefix) |
| `at` | timestamp (µs, UTC) | When the edge served the request |
| `received_at` | timestamp (µs, UTC) | When the control plane recorded it |
| `edge_id` | string | The edge's ULID |
| `identity` | string | As the client asserted it, `project~build`; empty when anonymous |
| `project_id`, `build_id` | string, optional | ULIDs (the API's `prj_`, `bld_` without the prefix) |
| `ecosystem`, `kind` | string | `kind` is `artifact`, `metadata` or `other` |
| `purl`, `version` | string | Versionless package URL and version; empty when not classified |
| `version_id` | int64, optional | The catalog's version ID |
| `filename` | string | |
| `status` | int32 | The HTTP status the client got |
| `cache` | string | `hit`, `miss` or `unknown` |
| `bytes`, `duration_ms` | int64 | |
| `source_ip` | string, optional | The client's address |
| `user_agent`, `request_id` | string | |

The archive holds source IPs and user agents, which exports leave out:
grant access to the storage accordingly.

## Rehydrating a month

`airlockctl ledger archive` lists the archived months. To query one with
SQL again:

```
airlockctl ledger rehydrate 2026-09 --ttl 3d --wait
psql … -c "SELECT purl, version, count(*) FROM ledger.rehydrated_2026_09 WHERE identity LIKE 'team-a/%' GROUP BY 1, 2"
```

A job fetches the file, checks its size and SHA-256 against what the
sweep recorded, loads it into `ledger.rehydrated_2026_09` (the columns of
`ledger.usage_events`) in one transaction, and checks the loaded rows'
count and IDs against the record too, so the table is complete or absent.
After three failed attempts the month shows as `failed`, with why. The
table is not part of the hot ledger: reports, exports and "who used X?"
do not read it. It is dropped when its TTL (1 to 30 days) ends; asking
again extends it. Rehydrating and its expiry are audited
(`ledger.rehydrate`, `ledger.rehydrate.expire`).

## Not yet

`ledger.archive` (how long archive files are kept) is recorded but nothing
is deleted from the archive.
