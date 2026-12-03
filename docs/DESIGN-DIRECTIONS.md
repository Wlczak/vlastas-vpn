# Four interface directions

Historical design study. Direction B is now implemented; see [current frontend setup and workflows](FRONTEND.md). The retention policy described as pending below is now implemented; see [current archival behavior](ARCHIVAL.md).

The latest feedback is explored in [round two](DESIGN-ROUND2.md), with [four multi-screen review sheets](design-round2-review.html) and [interactive variants](design-round2.html).

Open [the comparison page](design-directions-comparison.html), then open a direction at full size. The [interactive preview](design-directions.html) also has a direction switcher at the top. These studies leave the previous proposal unchanged.

Each direction uses the same administrator fixture: six registered devices, Brazil and Australia, one unassigned device and one archived device. Live devices account for 188 GB and the removed device for 18 GB over the illustrative last 30 days. Historical totals are 206 GB. The point of comparison is organisation, visual density and typography rather than different data or functionality.

| Direction | Organisation | Typography | Full-size screenshot | Mobile |
| --- | --- | --- | --- | --- |
| 1. Workbench | Framed table, left navigation and a persistent inspector underneath the selection | Verdana and conventional admin controls | [Workbench](design-workbench.png) | [Mobile](design-workbench-mobile.png) |
| 2. Register | Document-like page, open table, serif headings and a reference column | Georgia headings with Verdana tables and controls | [Register](design-register.png) | [Mobile](design-register-mobile.png) |
| 3. Device desk | Select a device from a list, then work on its location and usage alongside it | Tahoma / Segoe UI | [Device desk](design-split.png) | [Mobile](design-split-mobile.png) |
| 4. Route board | Devices grouped directly under each location, with unassigned devices as their own group | Trebuchet MS / Arial, with a darker application header | [Route board](design-routes.png) | [Mobile](design-routes-mobile.png) |

Fonts use local system stacks and may fall back on platforms where the first choice is unavailable. No fonts, images or scripts are fetched from the network. The four designs deliberately vary their structure, not only their font or accent color.

## Trying the previews

- Workbench: select a device row and use the inspector underneath to choose a location.
- Register: open a device name or the unassigned-device action to see its location form.
- Device desk: select a device on the left and choose its traffic location on the right.
- Route board: open a device within a location group and try moving it to another group.
- Every direction includes Locations, Usage and Settings views. Usage includes Old laptop as a removed device with retained upload/download totals. One-year retention and weekly expiry remain proposed backend work as described in [archival requirements](ARCHIVAL.md).

Search filters the sample device list where present. Applying a location changes only the in-memory fixture and marks the device as awaiting traffic. Reloading resets it. There are no real keys, persistent changes, requests to the backend or simulated successful VPN handshakes. Add-device, new-location and management dialogs explain the proposed action; they do not implement it. Periods and miniature charts are illustrative.

These are administrator design studies, not a replacement for the complete role-aware production specification. The existing proposal and account permissions remain the implementation reference until a direction is chosen.

## Review

Choose the closest direction, or identify parts of different directions that work. Useful distinctions include the amount of information visible at once, framed versus open tables, whether the page should centre on devices or locations, typography and how much surrounding context helps.

Desktop/mobile Chromium checks cover navigation, device search, selection, local location assignment, removed-device statistics, page overflow and script errors. The previews and comparison page make no external requests.
