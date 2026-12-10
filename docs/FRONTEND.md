# Management frontend

The frontend is embedded in the Go binary and served on the same address as the API. It implements **B — Grouped workspace** from [design round two](DESIGN-ROUND2.md): devices grouped under their location, navigation on the left, a user-icon dropdown, and network statistics/recent operations on the right. Settings use categories on the left and a form alongside them. There is no separate frontend server, Node build, CDN or browser-side API token storage.

## Start and sign in

1. Run `make bootstrap-admin` against the intended database. It prints a one-use administrator invitation token.
2. Start `make dev` and open `http://127.0.0.1:8080` (or your configured management address).
3. Choose **Use an invitation**, paste the token, and create the administrator account. Sign in.
4. In **Settings → General**, set the public WireGuard endpoint, for example `vpn.example:51821`.
5. In **Settings → Mullvad keys**, add WireGuard credentials already registered with Mullvad. Each simultaneous location uses one key.

For deployment use `make prod`, an HTTPS reverse proxy and `VVPN_PUBLIC_ORIGIN` as described in [account setup](ACCOUNTS.md). The development profile explicitly permits local HTTP sessions; production sessions use Secure cookies.

## Device and location workflows

- **Add a device:** name it, generate a WireGuard key in the browser or paste an existing public key, then select an initial ready location or leave it unassigned. Browser generation uses Web Crypto X25519 and requires a supporting browser over HTTPS or localhost. An unsupported browser can use the existing-key path.
- **Download configuration:** the generated private key stays in browser memory and is never submitted to the server. Download before leaving the completion screen. Closing/refreshing with an undownloaded key prompts before discarding it. No client private key is persisted by the frontend. With an existing public key, the completion screen gives the public connection parameters for the configuration you manage yourself.
- **Move/join/detach:** choose an existing ready location from the device row. The device retains its key, VPN address and endpoint. The backend drains its traffic for up to 30 seconds; the UI polls the operation and disables conflicting actions. An empty destination leaves it registered but unassigned.
- **Create a location:** search country, city or relay, choose a name and allocate a free registered key. Administrators may select a specific free key; ordinary users receive one automatically. An empty key pool or unavailable catalog has an explicit state. New locations appear as starting and are not offered as ready destinations until the operation completes.
- **Manage a location:** owners can change relay, stop, retry or delete subject to activity protection. Administrators can explicitly acknowledge an override and can take ownership. The old tunnel stops before the next starts. Deletion leaves devices registered and unassigned. Retry/start controls are shown when applicable; conflicts and startup failures remain visible.
- **Claim ownership:** an eligible assigned member can claim without restarting traffic. Claims do not renew an existing owner's tenure. Recent activity, ownership tenure and automatic unused-location cleanup follow the existing control policy.
- **Revoke a device:** removes peer access immediately while preserving its historical identity and traffic.

The `Tunnel ready` label reflects completed local setup. It does not claim that a remote Mullvad handshake or working internet exit has been verified. This release routes IPv4 only; configure or disable IPv6 on clients to prevent bypassing the tunnel.

## Roles and administration

Ordinary users see their own devices and permitted operations, all shared location choices, and free-key counts. They can create locations and manage or claim them subject to ownership rules. Other members' device names, keys, credential records and statistics are not exposed.

Administrators have all device/location controls plus:

- **Statistics:** named device/account/location filters, including removed devices, periods from one day to one year, per-device upload/download totals and throughput at the last refresh. Traffic is attributed at packet time. Historical names and original IDs survive removal; repeated names remain distinguishable by ID.
- **Settings:** cleanup timeout, public client endpoint, credential pool and read-only deployment/retention details.
- **Users:** one-use invitations, password-reset links, role changes, enable/disable and invitation revocation. Role/access changes revoke sessions and tokens; the last enabled administrator remains protected.

The account dropdown opens password and personal API-token settings or signs out. Invitation/reset links carry their one-use secret in the URL fragment, which is not sent to the server as part of the URL. The acceptance page removes the fragment from browser history after reading it. Tokens and invitation secrets appear once; closing refreshes their metadata lists.

## Implementation and security

Go `html/template` escapes account-supplied values. HTMX 2.0.11 is vendored locally, together with its [license](../webui/assets/HTMX-LICENSE); see the [official documentation](https://htmx.org/docs/). A small local script handles native dialogs, relay filtering, clipboard/downloads and ephemeral client keys. Alpine.js was unnecessary for these interactions.

HTML mutations require a session, matching Origin when supplied, and the session CSRF token. Every action uses the existing account-aware control facade or authentication service; hiding a button does not grant authorization. The JSON API remains available unchanged apart from additive statistics/operation metadata and retention behavior. Screen totals are aggregated in SQLite before joining display metadata, so a year report does not load every five-minute bucket into the web handler.

Pages are not cached, HTMX history snapshots are disabled, cookies are HttpOnly/SameSite, and a CSP permits local scripts/styles while disabling inline script execution. Device and location boards, statistics results, Mullvad key assignments, user and invitation lists, and API token lists refresh every five seconds. Refreshes pause while a dialog is open or the tab is hidden and leave editable forms and filters in place. Background refreshes do not renew the session idle timeout. Secret completion dialogs refresh their lists after closing, and pending operations keep conflicting controls disabled.

## Verification

`go test -race ./...`, `go vet ./...` and golangci-lint cover the backend, UI authorization/CSRF/origin/escaping, migrations, retention and encrypted forwarding. There is an optional browser check:

```sh
# Install Playwright/Chromium outside the repository, then expose its modules:
NODE_PATH=/path/to/node_modules node scripts/check-ui.cjs
```

The script starts a temporary Go test server with fake gateways and a fresh database, runs the workflows and cleans up. Set `VVPN_UI_SCREENSHOTS=/absolute/output/path` to retain screenshots. Normal `go test` runs skip this serving harness.

Browser checks cover sign-in/out, invitations and resets, ordinary-user permissions, credential upload, key generation/download compatibility, confirmation that the client private key never reaches the server, rename/move, location create/stop/start/delete, statistics and personal tokens. Real Mullvad exit connectivity still needs registered credentials and the [acceptance checks](ACCEPTANCE.md).

Screenshots below show the implemented frontend with isolated test data, not a live Mullvad exit:

- [Administrator devices](frontend-live/admin-devices.png)
- [User devices](frontend-live/user-devices.png)
- [Mobile user devices](frontend-live/user-mobile.png)
- [Settings](frontend-live/settings.png)
- [Statistics with a removed device](frontend-live/statistics.png)
- [Sign in](frontend-live/login.png)

The [original proposal](frontend-proposal.html), [four initial directions](DESIGN-DIRECTIONS.md), and [round-two variants](DESIGN-ROUND2.md) remain available as design history.
