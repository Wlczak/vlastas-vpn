# Accounts and shared connections

## First administrator

Back up an existing database before upgrading. The schema migration preserves credentials, device keys, addresses, and assignments. Existing resources are adopted by the first administrator; unowned legacy connections are not automatically expired before adoption.

```sh
go run . bootstrap-admin
```

This prints a secret, one-use invitation valid for one hour. Run it against the same `VVPN_DB_PATH` as the backend. Reissuing bootstrap replaces the previous bootstrap invitation; bootstrap is unavailable after the first account exists.

Start the server. Redeem the token with a protected request file (keep invitation tokens and passwords out of command history):

```json
{"token":"<invitation-token>","username":"admin","password":"<at-least-12-bytes>"}
```

```sh
curl --json @/secure/path/registration.json https://vpn.example/api/v1/auth/redeem
curl --cookie-jar /secure/path/cookies --json @/secure/path/login.json https://vpn.example/api/v1/auth/login
```

Login accepts `username` and `password`, and returns account metadata plus `csrf_token`. Cookie-authenticated mutations require that value in `X-CSRF-Token`; `GET /auth/me` returns it again after a reload. Logout and password changes revoke server-side authentication credentials.

Use HTTPS through a trusted reverse proxy, set `VVPN_PUBLIC_ORIGIN=https://vpn.example`, and keep the backend on loopback. Proxy forwarding headers are not used to infer a trusted origin. Cookies are Secure, HttpOnly, SameSite=Lax, and scoped to the host. For local HTTP development only, explicitly set `VVPN_ALLOW_INSECURE_HTTP=true`; this is refused on a non-loopback listener.

Usernames contain 3–32 lowercase letters/digits/dots/underscores/hyphens. Passwords contain 12–128 bytes. Argon2id hashes use a random salt, 64 MiB memory, three passes and one lane. At most two password hash jobs run concurrently. Login and invitation redemption permit ten attempts per remote IP per five minutes.

The browser interface is now available at the management address. Open **Use an invitation** on the sign-in page to redeem the bootstrap token, or use the API commands above. See [frontend workflows](FRONTEND.md).

## Invitations, sessions and tokens

Admins issue ordinary-user invitations using `POST /admin/invitations`. Invitations expire after seven days and can be listed or revoked. Their secret is shown once; lists expose only metadata. Admins can issue one-hour password-reset invitations using `POST /admin/accounts/{id}/reset`. No email delivery is included.

Browser sessions expire after 30 minutes idle or eight hours absolute lifetime. `POST /auth/tokens` issues a personal API token with a name and a 90-day lifetime. Supply it as `Authorization: Bearer <token>`; it has the account's current permissions, not a copied role. Session tokens cannot be used as bearer tokens. Only token hashes are persisted. List/revoke personal tokens using `/auth/tokens` and `/auth/tokens/{id}`.

Admins can change roles or enable/disable accounts through `/admin/accounts/{id}`. Changes revoke that account's sessions and tokens. Disabling also blocks its WireGuard peers; enabling restores peer registration and saved assignments. Shared connections serving other users are preserved. The last enabled administrator cannot be disabled or demoted. Password changes and resets also revoke sessions and personal tokens.

## Permission rules

| Capability | User | Admin |
| --- | --- | --- |
| Register/rename/revoke devices | Own devices | All devices |
| Join/move/detach devices | Own devices | All devices |
| Browse shared connections and relay catalog | Yes | Yes |
| Create a connection | Automatically allocate a free credential | Automatic or explicit credential selection |
| Read/upload/delete credential metadata | No | Yes; private keys are never returned |
| Change/start/stop/delete connection | Current owner, subject to activity protection | All; explicit force bypasses protection |
| Claim a connection | Assigned member, when eligible | Same rules, or explicit administrative force |
| Manage accounts, invitations, settings, usage | No | Yes |

A device may be registered without a connection. An empty/null `group_id` in a move request selects automatic assignment. The next WireGuard activity uses its saved location preference to choose an upstream. Devices keep their key and address.

## Ownership and cleanup

Each connection has one owner. A member can claim it after its owner's last activity in that connection was at least three minutes ago, or after the owner's 24-hour tenure. A claim requires an assigned device, transfers ownership atomically, grants a three-minute ownership grace period, and does not change traffic or reserve another key. Previous owners lose management rights. Self-claims cannot renew tenure.

Recent activity means authenticated device traffic, handshakes or keepalives, sampled every 15 seconds. Browser activity does not count. For owner-requested location changes, stops or deletion, another user's device seen within three minutes blocks the operation. The owner's own active devices do not block it. An admin can explicitly use `?force=true`; the normal up-to-30-second drain still applies.

Connections are deleted after 15 minutes without authenticated device activity, including a 15-minute initial setup window. Admins can configure the timeout between three minutes and 24 hours. Logging in, joining, claiming or changing ownership does not reset that cleanup clock. Repeated UI actions therefore cannot hold an otherwise unused key.

Cleanup follows normal drained deletion: stop the gateway, detach all devices, remove the connection, and release the key. A restart restores persisted activity and ownership timestamps. Unassigned devices can automatically allocate or share a connection when WireGuard is active. The explicit device disconnect endpoint pauses automatic assignment until the device is connected or moved through the management API, or **Automatic** is selected in the location picker.

## Statistics and configuration

`GET /admin/usage?user_id=...&group_id=...&device_id=...&days=365` returns current routed throughput/activity and per-device usage history, grouped into five-minute buckets. `days` is 1–365 and defaults to 30. Upload means client → upstream; download means upstream → client. Bytes include the routed IPv4 packet and exclude WireGuard transport overhead. Handshake/transport counters remain separate in connection status.

Routing captures the device/account/connection attribution at packet time. Samples flush every minute and on graceful shutdown. A crash can lose the last unflushed minute; statistics are operational measurements, not billing records. Historical device/location identities and display names remain available after removal. Reporting excludes traffic older than one year; physical historical cleanup runs weekly and catches up after downtime. Removing a device revokes access immediately, while its statistics remain attributed to the original identity. Usage is measured after this upgrade; earlier usage cannot be reconstructed.

`GET/PATCH /admin/settings` exposes the cleanup timeout and public WireGuard endpoint. Listener/database details are read-only deployment information. The public endpoint is returned by `/server` for future client configuration generation; changing it does not rebind the server's UDP listener.
