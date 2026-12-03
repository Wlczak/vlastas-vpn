# Frontend proposal — review before implementation

Open [the standalone proposal](frontend-proposal.html) in a browser. It works from a local file, requires no installation and makes no network requests. Every account, graph, key and connection shown is sample data. Buttons demonstrate a proposed flow; they do not operate the backend or generate real credentials.

Use the top controls to switch user/admin views, light/dark themes, and interface states. The sidebar links to overview, devices, shared connections, usage, configuration, account management and personal settings. Sign-in/invitation screens are included through the expired-session scenario or `?screen=login` / `?screen=invite`.

## Review surfaces

- **User overview:** own-device summary, unassigned device recovery, shared connections and ownership eligibility. Other users' device identities and credential records are absent.
- **Devices:** desktop table and mobile cards, join/move/unassigned flows, names, revocation and onboarding with browser-local key generation or existing public keys.
- **Connections:** relay selection, available-key capacity, claim confirmation, ownership tenure, active-user protection, own-device exemption and draining progress.
- **Admin usage:** 30-day history, per-user/per-connection filters, routed byte totals and current activity. WireGuard transport bytes are distinguished from routed usage.
- **Admin configuration/accounts:** credential pool, application settings, read-only deployment details, invitations, resets, roles and disabling accounts. Force operations require explicit acknowledgement.
- **Account/authentication:** invitation-only registration, login/session expiry, password changes, personal tokens and one-time secret handling.

State previews include an empty account, an exhausted credential pool, draining, failed startup, session expiry, and a connection where only your devices are online. Manage Brazil in the last state to review ordinary location changes/deletion; use the admin view in the normal state to review explicit override protection.

## Design decisions

A quiet utility interface: system typography, neutral surfaces, a restrained green accent, compact cards, clear ownership/activity labels and subtle hover transitions. Light and dark themes use the same structure. Navigation collapses on mobile; device actions remain visible in stacked cards. Dialogs use native focus handling and Escape dismissal, and motion respects reduced-motion preferences.

Read-only summaries stay visible while operations proceed. Changes use the backend's phases rather than showing success immediately after submission. Claims explain that only ownership changes. Cleanup messages preserve the distinction between an expired connection and a still-registered device.

The future production frontend will use Go `html/template`, HTMX navigation/fragments, local CSS and selective Alpine.js for dialog/search state. Assets should be embedded and served locally. Browser-local WireGuard key generation, validated downloads, actual charts, authentication forms and HTML handlers are intentionally not implemented in this proposal. Its small inline script is a self-contained fixture viewer, not a production client.

The production implementation should use escaped server templates and the existing account-aware control facade, CSRF-protected mutations, adaptive operation polling, disabled pending actions, and accessible keyboard/focus behavior. It must not reuse unsanitized fixture HTML rendering for account-supplied values.

## Screenshots and verification

- [Desktop overview](frontend-overview.png)
- [Dark admin usage](frontend-admin-dark.png)
- [Mobile overview](frontend-mobile.png)

The proposal was exercised in a local Chromium browser across all screens. Checks cover navigation, theme/state controls, dialogs, mobile layout, no page overflow, no script errors and no network requests. The production frontend remains subject to design review.
