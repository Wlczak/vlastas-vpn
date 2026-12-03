# Frontend proposal — review before implementation

The latest feedback is explored in [round two](DESIGN-ROUND2.md), with [four multi-screen review sheets](design-round2-review.html) and [interactive variants](design-round2.html).

Four alternative layouts are now available: [compare the directions](design-directions-comparison.html), [try the previews](design-directions.html), or read the [comparison notes](DESIGN-DIRECTIONS.md). The proposal below is preserved while a direction is chosen.

Open [the standalone proposal](frontend-proposal.html) in a browser. It works from a local file, requires no installation and makes no network requests. Every account, graph, key and connection shown is sample data. Actions demonstrate a proposed flow; they do not operate the backend or generate credentials.

This revision follows the request for a friendly, utilitarian interface with less startup styling. It opens on **Devices**, with ordinary tabs for **Devices** and **Locations**. Administrators also get **Usage**, **Users** and **Settings**. **My account** is available beside the signed-in name.

## Everyday screens

- **Devices:** the count and Add device action sit together immediately above the table. Device names open editing; location names open location selection. Unassigned devices offer Choose location directly in the row. Status includes recent activity where available. On narrow screens, rows stack with field labels.
- **Locations:** a searchable table with status, assigned/online device counts and ownership. Owned location names open management, claim actions sit beside the owner, and device assignment remains an explicit button. Filters select owned or claimable locations. Relay details and ownership restrictions sit in expandable rows. Changing-location and startup-failure states expand their explanations automatically.
- **Device setup:** add a device with a locally generated key or an existing public key. Location selection opens with the selected device or destination already chosen. This prototype does not generate keys or download configurations.
- **Location management:** create using a free registered key, join, claim, change location, retry or delete. Changes show blocked new traffic and a drain of up to 30 seconds; the old tunnel stops before the next starts. Other users' active devices protect locations from changes; administrators can acknowledge an override.

## Administration and accounts

- **Usage:** traffic history, activity totals and per-user/per-device/per-location filters on a separate admin screen. WireGuard transport bytes are distinguished from routed usage. The per-device table includes removed devices, original device IDs and upload/download totals. Its device selector filters the sample rows; chart, date and account/location filters remain illustrative.
- **Settings:** registered Mullvad keys, cleanup timeout, client endpoint and read-only deployment settings.
- **Users:** accounts, invitations, roles, disabling and password resets.
- **My account:** password changes and personal API tokens. Invitation and token secrets appear once in the proposed production flow.
- **Authentication:** sign-in, invitation acceptance and expired-session screens. Open `?screen=login` or `?screen=invite` directly.

## Visual direction

A traditional application page with a white background, familiar Arial/Helvetica typography, blue navigation links and modest bordered tabs for the selected page. Buttons are neutral gray; the main action has a stronger border and weight. Tables have shaded column headings, consistent spacing and visible row separators. Forms retain deliberate sizing, alignment and keyboard focus outlines. Green is reserved for positive status text; warnings and errors remain distinct.

The page stays styled and readable without decorative branding, oversized headings, floating dashboard cards, animations or a retro theme. A single compact header holds navigation and account controls. The working area starts at the left margin, headings put their action alongside the title, and the product footer is removed. Repeated page introductions and general notices are omitted; issues and actions appear within the affected row. Device names and locations use ordinary text links rather than a separate column of identical buttons. Statistics use plain summary figures and simple line charts. Technical explanations appear beside the relevant action or inside expandable details. Mobile rows retain their field labels and usable controls.

The prototype controls are collapsed beneath the page under **Design preview · sample data**. Switch account role, light/dark theme or interface state there. Available states include an empty account, no free keys, a location change, failed startup, an expired session and a location where only your devices are active. Switching to a user view returns admin screens to Devices. Direct links to admin screens also respect the preview role.

## Archival requirements

Traffic history must survive device removal and remain attributable to its original device, account and location. The Usage screen includes a removed-device example and a last-year range. Keep one year of history and run physical cleanup weekly. Removed devices and locations must disappear from operational views while remaining identifiable in retained statistics.

See [archival storage requirements](ARCHIVAL.md) for the agreed behavior, current backend gaps and proposed implementation commits. These are requirements for the next backend work; the prototype does not implement database retention. The current backend still retains only 30 days.

## Implementation boundary

The future production frontend will use Go `html/template`, HTMX navigation/fragments, local CSS and selective Alpine.js for dialog/search state. Assets should be embedded and served locally. This file remains a self-contained fixture viewer. It does not change the working VPN connection logic or introduce production frontend handlers.

Production should use escaped server templates and the existing account-aware control facade, CSRF-protected mutations, adaptive operation polling, disabled pending actions and keyboard/focus handling. The prototype's fixture HTML rendering must not be used for account-supplied values.

## Screenshots and verification

- [Desktop devices](frontend-overview.png)
- [Locations](frontend-locations.png)
- [Location change](frontend-changing-location.png)
- [Per-device usage, including removed devices](frontend-device-usage.png)
- [Dark admin usage](frontend-admin-dark.png)
- [Mobile devices](frontend-mobile.png)

Checked in Chromium at desktop and mobile widths across user/admin screens and interface states. Checks cover device-specific dialogs, destination selection, search/filter/no-results behavior, role navigation, native dialog dismissal, page overflow, script errors and unintended network requests. Screenshots reflect this revision. Backend integration remains pending design review.
