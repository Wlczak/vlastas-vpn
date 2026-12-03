# Vlasta's VPN

A Go backend that routes devices through independently selected Mullvad locations. Devices share one WireGuard endpoint; each group has its own registered Mullvad credential, relay, forwarding stack, and NAT state.

## Run

```sh
make bootstrap-admin  # First run: create an administrator invitation
make dev              # Local development with HTTP sessions
```

The API listens on `127.0.0.1:8080`, WireGuard on UDP `51821`, and SQLite data lives in `data/state.db`. The first run generates and persists a server private key. No upstream credentials are required to start the web interface or API. Open `http://127.0.0.1:8080`, choose **Use an invitation**, and paste the bootstrap token to create the first administrator. Then sign in.

For deployment, use `make prod` (or `make run`) behind an HTTPS reverse proxy and set `VVPN_PUBLIC_ORIGIN` to the public HTTPS origin. The production profile enforces secure sessions; the development profile explicitly allows HTTP sessions on a loopback listener. Both profiles build `bin/vlastas-vpn` and launch it with graceful signal handling. They use the same configuration and database, so bootstrap with the same environment as the intended launch profile.

Use `make build` to build without launching and `make help` to list targets. Set configuration in `.env`, exported environment variables, or on the command line, for example `make dev VVPN_API_ADDR=127.0.0.1:8081 VVPN_WG_PORT=51822`. Override `GO` or `BIN` to select the Go command or binary path. Go 1.26.11 or newer and Make are required; `go run .` remains available for direct execution.

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `VVPN_API_ADDR` | `127.0.0.1:8080` | Management HTTP listener |
| `VVPN_WG_PORT` | `51821` | Shared client WireGuard UDP port |
| `VVPN_DB_PATH` | `data/state.db` | SQLite database path |
| `VVPN_PUBLIC_ORIGIN` | request origin | Canonical HTTPS browser origin when behind a reverse proxy |
| `VVPN_ALLOW_INSECURE_HTTP` | `false` | Explicit local HTTP development mode; loopback only |
| `DOWN_PRIVATE_KEY` | generated on first run | Optional initial server identity; must match persisted identity thereafter |

An optional `.env` is loaded without overriding existing environment variables. The API requires authentication. Bootstrap an administrator with `make bootstrap-admin`, redeem the invitation in the browser, and use a session or personal API token. See [account setup and permissions](docs/ACCOUNTS.md). SQLite contains upstream and server private keys; the database is created with mode `0600`. Protect its directory and backups too. Run one backend process per database.

## Configure at runtime

Use **Settings → Mullvad keys** (or the API) to upload two **already registered** Mullvad WireGuard credentials, create locations (for example Brazil and Australia), then register client public keys in those groups. Each credential is assigned exclusively to one group. Ordinary users receive an available credential automatically; only admins manage the credential pool. Private keys are accepted on creation but never returned by the API.

See [API reference](docs/API.md) for request formats and [live acceptance checks](docs/ACCEPTANCE.md) for verification. The machine-readable specification is [OpenAPI](docs/openapi.json).

`GET /api/v1/server` returns the shared server public key, UDP port, client subnet, and MTU. A client gets a unique address from `10.1.0.2` through `10.1.0.254`; its address and endpoint stay unchanged when it moves between groups.

Example native WireGuard client configuration:

```ini
[Interface]
PrivateKey = <client-private-key>
Address = <assigned-client-address>/32
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = <public-key-from-server-api>
Endpoint = <backend-host>:51821
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

This step supports IPv4 only. Disable IPv6 on clients, or otherwise block IPv6 outside the tunnel, to avoid bypassing the VPN. Direct device-to-device traffic is blocked. Client private keys remain on clients.

## Location changes and device moves

Changes return an operation ID and proceed asynchronously:

`connected → draining → stopping → starting → connected`

While draining, new flows are dropped. Existing TCP flows continue until their shutdown is observed; UDP flows expire after 10 seconds of inactivity and ICMP echo exchanges after 5 seconds. The drain ends when no flows remain or after 30 seconds. At the deadline, remaining flows are interrupted. UDP applications have no close signal, so their completion is approximated by idle timeout.

The old gateway is completely stopped before its replacement starts. Changes requested by an owner are blocked by other users’ recently active devices; admins may explicitly override that protection. A startup failure leaves the group blocked; inspect the operation and retry using the start endpoint or select another relay. Other groups keep forwarding. Device moves drain only the moved device and invalidate its previous flow/queued-reply state at cutover. Connections are shared, claimable after owner inactivity or 24-hour tenure, and automatically cleaned up after 15 minutes without device activity. Cleanup preserves devices as unassigned.

Group status also exposes upstream byte counters and the latest handshake timestamp when available. The `connected` phase means the local WireGuard device and routing stack started successfully; it does not prove a remote handshake or working internet exit. Verify the live path with the acceptance procedure.

SQLite records requested configuration separately from runtime status. A restart restores enabled groups at their requested locations and marks interrupted operations failed; live transport connections and flow tables do not survive restart. SIGINT/SIGTERM drains traffic for up to 30 seconds before closing the endpoint.

## Migrating the previous `.env` setup

1. Keep `DOWN_PRIVATE_KEY` on the first run to preserve the client-facing server public key.
2. Upload `UP_PRIVATE_KEY` and `UP_INTERFACE_IP` through `POST /api/v1/credentials`. Use the UDP port from `UP_ENDPOINT` (normally `51820`).
3. Find the active relay matching the old upstream key/address in `GET /api/v1/locations`, then create a group with its hostname and the uploaded credential ID.
4. Register `DOWN_CLIENT_PUBLIC_KEY` as a device with address `10.1.0.2` in that group. Existing client configuration can then keep its key, address, and server endpoint.

Legacy `UP_*` and `DOWN_CLIENT_PUBLIC_KEY` variables are no longer applied automatically. The original `vpn.StartVpn` function remains available as a reference connection path. The grouped workspace frontend is served with the backend; see [frontend setup and workflows](docs/FRONTEND.md).

## Development

```sh
go test ./...
go test -race ./...
go vet ./...
```

Automated tests use fake gateways and isolated networking fixtures; real Mullvad connectivity requires registered credentials. The frontend is embedded in the Go binary and needs no Node build or CDN. See [setup, workflows, screenshots and browser verification](docs/FRONTEND.md). Administrator statistics retain per-device history, including removed devices, for one year with weekly expiry; see [archival behavior](docs/ARCHIVAL.md). No native client or Mullvad account-registration integration is included. The Android project remains on hold: [vlastas-vpn-android](https://github.com/Wlczak/vlastas-vpn-android).
