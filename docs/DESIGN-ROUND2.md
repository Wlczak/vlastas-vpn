# Design round two

Historical design study. Direction B is now implemented; see [current frontend setup and workflows](FRONTEND.md). The retention policy described as pending below is now implemented; see [current archival behavior](ARCHIVAL.md).

[Open the screenshot review](design-round2-review.html), [compare device layouts](design-round2-overview.html), or [try the interactive variants](design-round2.html). The previous rounds remain intact.

## Feedback applied

- Retain the framed workbench table from direction 1 as one foundation.
- Retain direction 4's location grouping, statistics and recent updates on the right as another foundation.
- Remove the application title and decorative header. Variant C has a top bar only because it contains actual navigation.
- Replace the account name in the surrounding layout with a conventional user icon, chevron and dropdown. Names and role appear inside the dropdown. Round and square icon containers are both represented.
- Drop the newspaper direction and serif headings.
- Use the list-and-detail arrangement from direction 3 for settings categories, not as the primary device interface.
- Supply multiple screenshots per design, including the open account menu, rather than expecting the interactive preview to explain the design.

## Variants and screenshots

| Variant | What changes | Devices | Settings | Statistics | Account menu | Mobile |
| --- | --- | --- | --- | --- | --- | --- |
| A. Table console | Framed table and selected-device inspector, account at the top of the left rail, stats on the right | [Devices](round2-console-devices.png) | [Settings](round2-console-settings.png) | [Statistics](round2-console-usage.png) | [Menu](round2-console-account.png) | [Mobile](round2-console-mobile.png) |
| B. Grouped workspace | Open location groups, left navigation and round account control, stats/updates in a reference column | [Devices](round2-groups-devices.png) | [Settings](round2-groups-settings.png) | [Statistics](round2-groups-usage.png) | [Menu](round2-groups-account.png) | [Mobile](round2-groups-mobile.png) |
| C. Navigation tabs | Location groups with functional top navigation, square account control on the right and framed statistics | [Devices](round2-topnav-devices.png) | [Settings](round2-topnav-settings.png) | [Statistics](round2-topnav-usage.png) | [Menu](round2-topnav-account.png) | [Mobile](round2-topnav-mobile.png) |
| D. Flexible workbench | Table/grouped switch, optional stats panel, inline device inspector, account control at the bottom of the left rail | [Devices](round2-flex-devices.png) | [Settings](round2-flex-settings.png) | [Statistics](round2-flex-usage.png) | [Menu](round2-flex-account.png) | [Mobile](round2-flex-mobile.png) |

Each design also has a four-screen review sheet: [A](round2-console-review.png), [B](round2-groups-review.png), [C](round2-topnav-review.png), [D](round2-flex-review.png). Each contains devices, settings, statistics and the open account menu. Individual images above are available at full size. The HTML review uses the same screenshots.

## Trying the controls

Device search works in every variant. A and D open the selected device in an inspector underneath the device table/groups. B and C open its location form in a dialog. Applying a location changes only the in-memory sample, marks the device as awaiting traffic and updates assignment counts. It does not claim a new tunnel has connected. Reloading resets the samples.

The account icon opens a dropdown; My account opens password controls. Escape and outside clicks close the dropdown. Sign out and forms explain that they are previews. D can switch between Table and By location and hide/show Statistics & updates. On mobile, global navigation becomes horizontal and the account menu stays within the viewport.

Settings have separate General, Mullvad keys, History and Account access categories. On desktop they use left-side category navigation with a form alongside; on mobile categories become a scrollable row. Statistics include a removed device and attributed upload/download values. The one-year archival policy and weekly expiry remain pending backend work documented in [ARCHIVAL.md](ARCHIVAL.md).

## Review questions

1. Should devices primarily be shown in one table, grouped by location, or with a switch between them?
2. Should global navigation be on the left or across the top, and should the account icon sit at the top or bottom?
3. Should statistics and updates always remain visible on desktop, be collapsible, or be limited to the overview?

The variants explore these choices without selecting a final answer. All use the same administrator fixtures: six current devices, one removed device, two locations, 188 GB of current-device traffic and 18 GB of archived-device traffic. They remain design studies rather than a complete implementation of account permissions or production forms.

## Validation

Chromium checks cover all four desktop/mobile variants, device assignment, search, settings category navigation, archived usage, account dropdowns and account navigation. They also cover D's view switch and collapsible stats. There are no script errors, external requests or page-level horizontal overflow in the checked views. The backend and working VPN logic are unchanged.
