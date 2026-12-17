# Management API

Base path: `/api/v1`. Requests and responses use JSON with snake_case fields. IDs are opaque. The API requires a browser session plus CSRF header for mutations, or a personal bearer token. Only login and invitation redemption are public. It binds to loopback by default. See [account setup, authorization, claims and cleanup](ACCOUNTS.md).

## Resources

| Method | Path | Request / result |
| --- | --- | --- |
| GET | `/server` | Public key, listener port, client subnet and MTU |
| GET | `/locations` | `{locations, fetched_at, stale, error?}`; active IPv4 WireGuard relays |
| POST | `/credentials` | `{name, private_key, address, port?}` → credential metadata (`201`) |
| GET | `/credentials` | Credential metadata array; never private keys |
| GET / DELETE | `/credentials/{id}` | Metadata / delete unused credential (`204`) |
| POST | `/groups` | `{name, hostname, credential_id?}` → `{group, operation}` (`202`) |
| GET | `/groups` | Group status array |
| GET / DELETE | `/groups/{id}` | Status / asynchronously delete an empty group |
| POST | `/groups/{id}/location` | `{hostname}` → operation (`202`) |
| POST | `/groups/{id}/start` | Start or retry the requested location → operation (`202`) |
| POST | `/groups/{id}/stop` | Drain and stop → operation (`202`) |
| POST | `/devices` | `{name?, public_key, group_id?, address?}` → registered device (`201`) |
| GET | `/devices` | Device array |
| GET / DELETE | `/devices/{id}` | Device / immediately revoke (`204`) |
| POST | `/devices/{id}/group` | `{group_id}` → drained move operation (`202`) |
| POST | `/groups/{id}/claim` | Transfer eligible ownership without changing the route |
| PATCH | `/devices/{id}` | `{name}` → rename a permitted device (`204`) |
| POST | `/devices/{id}/connect` | `{country?, hostname?}` → reuse or provision an upstream and assign the device asynchronously (`202`) |
| POST | `/devices/{id}/disconnect` | Detach an owned device and queue deletion if the previous group has no assigned devices (`202`) |
| GET | `/credential-pool` | Available/total credential counts; no credential records |
| GET/PATCH | `/admin/settings` | Read configuration / update `cleanup_timeout`, `public_endpoint` |
| GET | `/admin/usage` | Per-device history (1–365 days; default 30) and filtered throughput/activity; admin only |
| GET | `/admin/device-sessions` | Persisted device sessions and per-session usage and flow-limit drops. Admin only. |
| GET | `/operations` | Operation history |
| GET | `/operations/{id}` | Current operation progress |

A credential address is the IPv4 address assigned to an already registered Mullvad key, without `/32`. The optional upstream UDP port defaults to `51820`. Each credential belongs to at most one group, including stopped groups. Create a different credential for every simultaneous upstream connection.

Device addresses, when omitted, allocate the first free address in `10.1.0.2..254`. Public keys and addresses must be unique. Group moves keep the address and endpoint unchanged. Device creation is refused while its group is transitioning. Moves require a running destination group and serialize against transitions on either involved group.

Groups include `upstream` byte counters and an optional `last_handshake` timestamp for the real gateway. Groups expose `location` (requested hostname), `applied_location` (currently installed hostname), `enabled`, `phase`, and any `error`. `pending` flags a conflicting operation; `pending_phase` reports a group-wide transition while `phase` describes the installed runtime. Saving a request is not a successful gateway startup. `connected` describes local setup; verify a handshake and actual exit separately.

Operations expose `id`, `kind`, `group_id`, optional `device_id`, `target`, `phase`, `deadline`, `remaining_flows`, `error`, `created_at`, optional `finished_at`, and `resource_name`. Terminal phases are `completed` and `failed`; poll the URL in the response `Location` header. During a location drain, the old hostname remains applied until stopped. There is never a second active location in the same group.

A device move leaves its current `group_id` unchanged during the drain; the operation's `target` holds the requested destination. A stop disables restart restoration. Revocation is immediate, even during draining. Deleting a connection detaches its devices after draining; active devices owned by other users block deletion unless an admin explicitly forces it. Deleting an assigned credential returns a conflict.

## Usage and archival history

`GET /admin/usage` accepts optional `user_id`, `group_id`, `device_id`, and `days` (1–365, default 30). History retains five-minute bucket attribution to all three IDs. Entries include `device_name`, `username`, `group_name` and a `removed` device flag, with upload/download byte counts. Live throughput uses the same ID filters. Upload is client to upstream; download is upstream to client. Routed IPv4 bytes exclude WireGuard overhead.

`flow_limit_drops` counts packets dropped at the per-device flow limit for devices matching the current ID filters. This live counter is independent of `days` and resets when a device's route is revoked or the server restarts.

Device and location removal does not cascade-delete usage or its display identity. Reports enforce the requested period within a one-year maximum; weekly cleanup deletes expired history. Names can change or be reused, so original IDs remain the reporting identity. See [archival storage behavior](ARCHIVAL.md).

## Account endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/auth/login`, `/auth/redeem` | Public login / one-use invitation redemption |
| GET | `/auth/me` | Account and session CSRF token |
| POST | `/auth/logout`, `/auth/password` | Revoke login / change password and revoke credentials |
| GET/POST | `/auth/tokens` | List token metadata / issue a named 90-day token |
| DELETE | `/auth/tokens/{id}` | Revoke own personal token |
| GET/POST | `/admin/invitations` | Admin list/create invitations |
| DELETE | `/admin/invitations/{id}` | Admin revoke invitation |
| GET | `/admin/accounts` | Admin list accounts |
| PATCH | `/admin/accounts/{id}` | Admin set `role` and/or `enabled` |
| POST | `/admin/accounts/{id}/reset` | Admin issue password reset invitation |

`/auth/login` accepts `{username,password}`; `/auth/redeem` accepts `{token,username,password}` (omit username for resets). `/auth/password` accepts `{old_password,new_password}`. `/auth/tokens` accepts `{name}`. Account roles are `admin` and `user`. Personal API tokens inherit current account permissions.

`?force=true` on admin group changes/deletion/claim explicitly overrides activity or claim protection. It does not bypass drain ordering. Users can join all shared connections, but see only their own devices/operations and cannot enumerate credentials.

## Example setup

Authenticate first and pass your protected cookie jar plus CSRF header, or a bearer token, on the following requests. Put a credential JSON document in a protected file outside the repository:

```json
{"name":"Brazil upstream","private_key":"<registered-private-key>","address":"10.64.0.2"}
```

```sh
curl --json @/secure/path/credential.json http://127.0.0.1:8080/api/v1/credentials
curl http://127.0.0.1:8080/api/v1/locations
curl --json '{"name":"Brazil","credential_id":"<credential-id>","hostname":"<relay-hostname>"}' http://127.0.0.1:8080/api/v1/groups
curl http://127.0.0.1:8080/api/v1/operations/<operation-id>
curl --json '{"public_key":"<client-public-key>","group_id":"<group-id>"}' http://127.0.0.1:8080/api/v1/devices
```

Repeat with a different credential and relay for Australia. Wait for group startup before adding devices. Client private keys are never sent to this API.

## Failure behavior

Errors have the shape `{"error":{"message":"..."}}`. `401` means missing/expired authentication, `403` denied permissions, `429` authentication throttling, `400` invalid input, `404` a missing resource, `409` a conflicting assignment or operation, and `503` an unavailable dependency or storage/runtime failure. Request bodies are limited to 64 KiB and reject unknown fields or trailing JSON.

The relay catalog refreshes every five minutes. A failed refresh preserves the last good list and marks it stale. With no successful fetch, `/locations` returns `503` with catalog status. Selecting an unavailable/ineligible hostname never silently chooses another relay.

Mutations commit desired state before reconciling network operations. A crash can therefore leave a request pending; restart marks its old operation interrupted and restores enabled groups from desired configuration. If a location startup fails, traffic stays blocked until an explicit retry or another selection. A local `connected` state cannot guarantee remote Mullvad availability.

## Compatibility endpoints

- `GET /getLocationList` returns the relay array.
- `GET /getCurrentLocation?group_id=...` returns the applied relay in the old `{Location: ...}` shape.
- `POST /setLocation` accepts `{group_id, LocationHostname}` or `{group_id, location_hostname}` and returns an asynchronous operation (`202`).

The current-location and set-location adapters allow omission of `group_id` only if exactly one group exists. The new group API is preferred.

For a normal connection, call `POST /devices/{id}/connect`. An empty body object selects any location, a country code selects any relay in that country, and a hostname selects a specific relay. Poll the returned operation until it completes before starting the phone tunnel. For a `connect` operation, `target` is the group ID. The server may return a `location` operation when switching a group assigned solely to that device, in which case `group_id` identifies the destination. Device disconnect and group stop or deletion drain active flows for up to five seconds.

`GET /admin/device-sessions` requires `device_id` and accepts optional `user_id`, `group_id`, and `days` (1–365, default 30). Results are newest first and include sessions overlapping the selected period. Usage and flow-limit drops cover the entire session. Sessions are saved with usage during the normal flush, and ended sessions are retained for one year.
