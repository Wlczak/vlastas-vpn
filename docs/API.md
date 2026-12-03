# Management API

Base path: `/api/v1`. Requests and responses use JSON with snake_case fields. IDs are opaque. The API has no user authentication yet and binds to loopback by default.

## Resources

| Method | Path | Request / result |
| --- | --- | --- |
| GET | `/server` | Public key, listener port, client subnet and MTU |
| GET | `/locations` | `{locations, fetched_at, stale, error?}`; active IPv4 WireGuard relays |
| POST | `/credentials` | `{name, private_key, address, port?}` → credential metadata (`201`) |
| GET | `/credentials` | Credential metadata array; never private keys |
| GET / DELETE | `/credentials/{id}` | Metadata / delete unused credential (`204`) |
| POST | `/groups` | `{name, credential_id, hostname}` → `{group, operation}` (`202`) |
| GET | `/groups` | Group status array |
| GET / DELETE | `/groups/{id}` | Status / asynchronously delete an empty group |
| POST | `/groups/{id}/location` | `{hostname}` → operation (`202`) |
| POST | `/groups/{id}/start` | Start or retry the requested location → operation (`202`) |
| POST | `/groups/{id}/stop` | Drain and stop → operation (`202`) |
| POST | `/devices` | `{public_key, group_id, address?}` → registered device (`201`) |
| GET | `/devices` | Device array |
| GET / DELETE | `/devices/{id}` | Device / immediately revoke (`204`) |
| POST | `/devices/{id}/group` | `{group_id}` → drained move operation (`202`) |
| GET | `/operations` | Operation history |
| GET | `/operations/{id}` | Current operation progress |

A credential address is the IPv4 address assigned to an already registered Mullvad key, without `/32`. The optional upstream UDP port defaults to `51820`. Each credential belongs to at most one group, including stopped groups. Create a different credential for every simultaneous upstream connection.

Device addresses, when omitted, allocate the first free address in `10.1.0.2..254`. Public keys and addresses must be unique. Group moves keep the address and endpoint unchanged. Device creation is refused while its group is transitioning. Moves require a running destination group and serialize against transitions on either involved group.

Groups include `upstream` byte counters and an optional `last_handshake` timestamp for the real gateway. Groups expose `location` (requested hostname), `applied_location` (currently installed hostname), `enabled`, `phase`, and any `error`. Saving a request is not a successful gateway startup. `connected` describes local setup; verify a handshake and actual exit separately.

Operations expose `id`, `kind`, `group_id`, optional `device_id`, `target`, `phase`, `deadline`, `remaining_flows`, and `error`. Terminal phases are `completed` and `failed`; poll the URL in the response `Location` header. During a location drain, the old hostname remains applied until stopped. There is never a second active location in the same group.

A device move leaves its current `group_id` unchanged during the drain; the operation's `target` holds the requested destination. A stop disables restart restoration. Revocation is immediate, even during draining. Deleting a non-empty group or an assigned credential returns a conflict.

## Example setup

Put a credential JSON document in a protected file outside the repository:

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

Errors have the shape `{"error":{"message":"..."}}`. `400` means invalid input, `404` a missing resource, `409` a conflicting assignment or operation, and `503` an unavailable dependency or storage/runtime failure. Request bodies are limited to 64 KiB and reject unknown fields or trailing JSON.

The relay catalog refreshes every five minutes. A failed refresh preserves the last good list and marks it stale. With no successful fetch, `/locations` returns `503` with catalog status. Selecting an unavailable/ineligible hostname never silently chooses another relay.

Mutations commit desired state before reconciling network operations. A crash can therefore leave a request pending; restart marks its old operation interrupted and restores enabled groups from desired configuration. If a location startup fails, traffic stays blocked until an explicit retry or another selection. A local `connected` state cannot guarantee remote Mullvad availability.

## Compatibility endpoints

- `GET /getLocationList` returns the relay array.
- `GET /getCurrentLocation?group_id=...` returns the applied relay in the old `{Location: ...}` shape.
- `POST /setLocation` accepts `{group_id, LocationHostname}` or `{group_id, location_hostname}` and returns an asynchronous operation (`202`).

The current-location and set-location adapters allow omission of `group_id` only if exactly one group exists. The new group API is preferred.
