# Archival storage and device usage — agreed requirements

The statistics must show which device generated traffic, including devices that have since been removed. Historical records must remain useful when devices, accounts or locations are removed, renamed or reassigned. Retain one year of history; run a weekly cleanup to permanently remove expired records.

This document records the requirement during frontend design. The database and API changes below are pending implementation.

## Required behavior

- Attribute upload/download bytes to stable device, account and location IDs at the time traffic was recorded. Do not recalculate historical ownership or location from current assignments.
- Show device names and original IDs in history, with a removed/archived label and removal date where applicable. Reusing a name, address or public key must not merge two devices' histories. Preserve the display metadata needed to distinguish historical identities and renames.
- Removing a device immediately revokes its VPN access and removes it from active lists. Archive its non-secret identity and metadata; keep its retained traffic accessible to administrators. Removal must not cascade-delete usage.
- Apply the same archival approach to location identities, relevant account display metadata and completed operations. Keep active runtime configuration separate from history. Archived entries must not be loaded as live devices, reconnect tunnels or reserve reusable addresses or keys.
- Preserve only the metadata needed to explain history. Revoked authentication tokens, invitation secrets, password material and deleted upstream private keys are not historical reporting data and must not be retained as archive payloads.
- Administrators can filter by device, including removed devices, and by account, location and date range. Show per-device upload, download and total bytes, alongside account totals. Archived devices have historical usage but no live throughput.

## Retention and weekly cleanup

Use a rolling 365-day window for usage, based on the traffic bucket timestamp. Archive metadata and completed-operation records expire 365 days after their archival/completion timestamp, provided no retained usage still needs that identity. Active configuration is not subject to historical expiry. Account and location metadata needed by retained records must remain resolvable until those records expire.

Run an idempotent cleanup once per seven days. Persist the last successful cleanup in SQLite; after downtime, perform one overdue cleanup and resume the weekly cadence. Only record success after the cleanup transaction commits. A failed cleanup must remain eligible for retry.

Queries enforce the one-year window independently of cleanup. Expired rows can remain on disk until the next weekly run (up to seven days later), but do not appear in reports. Delete expired usage first, then unreferenced expired archive records. Indexed timestamp queries and bounded batches should keep cleanup from holding long write locks. Checkpoint cleanup must preserve the usage recorder's retry/idempotency guarantees.

## Current implementation gaps

- `usage_buckets` already includes device/account/location IDs and has no cascading device foreign key, so deleting a live device does not itself delete its usage buckets.
- `metrics.Recorder.History` aggregates by account and location, discarding the device dimension in API results. Live statistics also aggregate by account/location.
- `metrics.Recorder.Flush` deletes usage older than 30 days on every flush. There is no weekly historical cleanup schedule.
- `storage.Store.Save` replaces active configuration tables. Deleted devices and locations lose their display metadata; archival tables must be independent of that replacement.
- Settings currently report a 30-day usage retention period. The revised preview's one-year policy is a requirement, not the current runtime behavior.

## Proposed implementation commits

1. **Archive identities and completed records:** add migrations, independent archive storage and deletion/rename snapshots. Exclude archives from live restore and resource uniqueness constraints. Verify removal revokes access while history remains identifiable across restarts and ID/name/address reuse.
2. **Expose per-device statistics:** retain the device dimension in historical/live queries, add device/date filters and return archived display metadata. Verify traffic before and after moves or ownership changes remains attributed correctly and totals reconcile with account/location reports.
3. **Implement one-year retention and weekly cleanup:** remove flush-time 30-day deletion, add durable scheduling and retention reporting, then test cutoff boundaries, restart catch-up, retries and preservation of referenced metadata and live configuration.
4. **Connect the Usage screen:** wire the device table, removed labels, filters and one-year date range to the real API, including empty-history states after expiry. Cover a complete create/traffic/remove/restart/report/cleanup lifecycle.
