# Acceptance checks

## Automated coverage

Run `go test ./...`, `go test -race ./...`, and `go vet ./...`.

The suite covers SQLite reopen/rollback/constraints, server identity persistence, catalog failures and caching, management API requests/conflicts/redaction, flow draining and deadlines, independent NAT stacks and reverse translation, late replies after moves, and encrypted WireGuard forwarding through a local synthetic upstream. The local networking tests require permission to bind loopback TCP/UDP sockets. No Mullvad credentials are needed.

The local encrypted test exercises a real client WireGuard device → shared server WireGuard device → existing gVisor forwarding/NAT → upstream WireGuard device → synthetic provider, then the full reply path. This validates transport wiring, not a real Mullvad account or public exit.

## Live Mullvad verification

Use two distinct, registered Mullvad WireGuard credentials. Do not upload client private keys.

1. Bootstrap an administrator and authenticate as described in [account setup](ACCOUNTS.md). Start the backend with a protected database directory. Confirm `GET /api/v1/server` and `GET /api/v1/locations` succeed.
2. Upload both credentials. Create Brazil and Australia groups with eligible hostnames from the catalog. Poll their operations until complete; check the requested and applied hostname agree.
3. Register at least one device in each group and install native WireGuard client configurations using the same server endpoint and their assigned addresses.
4. From both devices, fetch `https://ipv4.am.i.mullvad.net/json`. Confirm each reports Mullvad connectivity and its group's selected country. Check group `upstream.last_handshake` and byte counters. A `connected` local state by itself does not prove a working exit.
5. Keep traffic active in Australia while switching the Brazil group to another relay. In Brazil, keep an existing TCP transfer open before submitting the request. Confirm it continues during draining; a fresh TCP connection must not pass during the drain. Stop the transfer and confirm the switch proceeds when its tracked connection closes.
6. Repeat with an active transfer lasting longer than 30 seconds. Confirm the transition starts stopping at the deadline, then starts the replacement; expect the old transfer to reconnect. Australia must remain usable throughout. Check requested/applied location and operation phases while polling.
7. Repeat with UDP traffic. Existing tuples can continue, new tuples are blocked, and an existing tuple expires after 10 idle seconds. UDP does not identify application-level sessions, so another request using the same tuple counts as the same flow.
8. Move one device between the groups. Confirm its old flows drain before its assignment changes, then verify its exit changes without changing its WireGuard address or endpoint. Check other devices remain usable.
9. Test a startup failure using an intentionally unusable upstream configuration in a separate test group. Local validation errors fail the operation; after a failed startup, traffic must stay blocked. A remote server that is unreachable can still leave WireGuard locally started, so use handshake timestamps/actual probes to distinguish that case. No automatic alternate exit is selected.
10. Restart the backend. Confirm server identity, credentials, devices and requested locations persist. An interrupted operation should be recorded as failed, and enabled groups should restore at their requested locations. Existing client transport connections may reconnect.
11. Send SIGTERM with traffic active. Confirm no new flows pass during shutdown and the process exits after draining or the 30-second cap.

IPv6 is outside this stage; disable or block it on clients during acceptance to ensure the exit checks measure the intended path. Use HTTPS for browser sessions and keep administration access appropriately restricted.

## Operational limits

- One process owns the database. Roles, invitations, account ownership and API authentication are included. Automatic Mullvad registration is separate work.
- At most 253 client addresses, 65,536 tracked flows globally and 4,096 per device. Excess flows are dropped. TCP tracking has a 120-second initial timeout and five-day established idle expiry; draining still has a 30-second cap.
- Fragment reassembly is limited to 256 datagrams, 4 MiB and a 10-second lifetime. Overlapping fragments are rejected.
- Dispatcher and virtual-interface queues are bounded; overload drops packets instead of allowing unbounded memory growth.
- Credentials and persisted server identity are stored in the local database, not encrypted at rest. Restrict its directory and backups.
- A process restart resets NAT state and live flow tracking; it cannot preserve established transport sessions.


## Step 2 acceptance

1. Redeem a bootstrap invitation, issue an ordinary-user invitation and verify both reject reuse/expiry. Confirm uninvited registration is unavailable.
2. Verify secure cookies, CSRF rejection, token expiry/revocation and disabled-account access. Every management route must reject anonymous requests, including compatibility endpoints.
3. As two users, register devices and share a connection. Verify neither can inspect or modify the other's devices or enumerate credentials. Concurrent creation with one free credential must produce one winner.
4. Check owner inactivity at three minutes and tenure at 24 hours. Claiming must transfer the single owner without restarting the gateway; self-claiming cannot reset tenure.
5. Keep another user's device online. Confirm the owner cannot change/delete the connection, while own-device activity alone does not block the owner. An explicit admin override must still drain and stop before replacement.
6. Stop all device activity, including keepalives, for the cleanup interval. Confirm the key remains reserved until shutdown completes, all devices survive as unassigned, and returning devices do not allocate another key automatically.
7. Verify per-account/per-connection usage attribution before and after a device move, restart persistence, 30-day retention, and administrator-only statistics/settings.
8. Review the static frontend proposal independently. Its fixture controls must not contact the backend or handle real credentials; production frontend implementation follows design approval.
