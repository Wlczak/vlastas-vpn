# Archival storage and device usage

Usage remains attributable after a device or location is removed. The backend retains a rolling **365 days** of traffic and performs physical expiry **weekly**, with an overdue cleanup after downtime.

## What is retained

- `usage_buckets` records device/account/location IDs at packet time, alongside upload/download counters. Moving devices or transferring ownership does not rewrite prior attribution.
- `resource_history` stores non-secret device and location identities independently of the active configuration tables: original ID, last-known name, owner and minimal address/relay metadata. Removing a resource marks it archived in the same transaction as configuration replacement. It cannot reappear as a live device or tunnel or reserve an address/key.
- Completed operations have creation/completion timestamps and a resource name. They expire after a year. Legacy operations without timestamps receive a retention starting point when first loaded after upgrading.
- Accounts remain current configuration, including disabled accounts, so their display names remain resolvable. There is no account hard-delete operation. Active configuration is not aged out just because it is old.
- Revoked authentication credentials, expired invitation/token hashes, password material and deleted upstream private keys are not historical reporting payloads. Normal authentication expiry/revocation remains in effect.

Device IDs are never derived from names, addresses or public keys. Reusing these values on a newly registered device does not merge its history with the removed identity. Renames update the last-known display name; original IDs and packet-time account/location attribution remain stable. This is not a full rename/audit event log.

## Reporting

`GET /api/v1/admin/usage` accepts `days` (1–365, default 30), `user_id`, `group_id` and `device_id`. It returns five-minute series retaining all three attribution IDs, display names and a removed-device flag. Live throughput respects the selected device/account/location filters.

The administrator Statistics screen aggregates those values by device/account/location and offers named filters containing archived identities. Expired traffic is excluded by timestamp on every query, independently of when the next physical cleanup runs.

## Weekly cleanup

The last successful cleanup is stored in the separate `maintenance` table. Normal maintenance checks whether seven days have elapsed. An overdue startup performs one cleanup when maintenance next runs; a failed cleanup remains due for retry.

Cleanup first expires usage/checkpoints, then archived identities older than a year that no remaining usage references. The recorder protects its in-flight retry checkpoint. The successful schedule update commits with the historical cleanup. Completed operations are pruned through the manager's serialized state path so subsequent snapshot saves cannot resurrect them. Live credentials, devices, accounts, groups and pending operations are preserved.

Expired historical rows may remain on disk until the next weekly run, or until the application resumes after downtime. They do not remain visible in reports. This process deletes expired database rows; it does not claim forensic erasure from old backups or freed SQLite pages.

## Upgrading

Schema version 3 adds archive identities, indexes and durable cleanup state. It backfills metadata for currently registered devices and locations before any deletion. Independent history is excluded from active-configuration snapshot replacement.

Previously pruned traffic cannot be recovered. Deleted resources predating the migration may have only their original IDs in surviving usage; reports fall back to those IDs and mark the absent device as removed. Usage flushes every minute and on graceful shutdown; a crash can lose the last unflushed minute.

Tests cover name/address/key reuse with a new identity, retained attribution after removal, one-year query and physical cutoffs, a persisted weekly schedule, restart catch-up and preservation of active metadata. The browser check includes a removed device in statistics.
