## ADDED Requirements

### Requirement: Visual foundation
Every page of the web interface SHALL take its colours, type scale, spacing, radii, shadows and focus ring from one set of CSS custom properties, with values for light and dark mode chosen by the user's `prefers-color-scheme`. The root element SHALL declare `color-scheme: light dark`, and the page SHALL carry `<meta name="color-scheme" content="light dark">`. Text and marks SHALL have a contrast of at least 4.5:1, and control borders, focus indicators and the current-page indicator at least 3:1, against every surface they appear on, in both modes (WCAG 2.2 AA). The states ok, warning, error and no data SHALL each be shown with a colour, an icon and a word, never by colour alone. Every focusable element SHALL show a visible focus indicator with `:focus-visible`, which SHALL stay visible under `forced-colors: active`. With `prefers-reduced-motion: reduce`, the interface SHALL show no transitions or animations. The observed, inferred, estimated, stale, source and provisional marks SHALL keep their text and meaning. A table that can be wider than its card SHALL scroll inside a region that is in the keyboard's Tab order, has an accessible name taken from the table's title in the current language, and shows the common focus indicator. The table that is a chart's accessible alternative, one row per interval, SHALL sit in a native disclosure (`details` and `summary`), closed by default, whose summary names it and gives its number of rows in the current language.

#### Scenario: Dark mode
- **WHEN** the browser prefers a dark colour scheme
- **THEN** every page, its form controls and its scrollbars use the dark values, and the ok, error, NetFlow and provisional marks have at least 4.5:1 contrast on the dark surfaces

#### Scenario: Contrast of the tokens
- **WHEN** the automated contrast test computes every text and mark token against every surface token, in light and dark mode
- **THEN** each pair is at least 4.5:1, and each control border, focus and current-page indicator token is at least 3:1, or the test fails and names the pair

#### Scenario: Status without colour
- **WHEN** the service status, a run status or a monitoring status is shown
- **THEN** it carries a word and an icon or line style in addition to its colour

#### Scenario: Keyboard focus
- **WHEN** a user moves through any page with the Tab key
- **THEN** every link, button, field and summary of a disclosure shows the common focus indicator

#### Scenario: Wide table
- **WHEN** a table is wider than its card and a keyboard user moves through the page with the Tab key
- **THEN** the table's scroll region receives the focus with the common focus indicator, its name is the table's title, and the arrow keys scroll it

#### Scenario: Points of a chart
- **WHEN** the user charts an interface on the traffic page
- **THEN** under the chart a closed disclosure reads "Ver los puntos de la gráfica (N)" in Spanish or "Show the points of the chart (N)" in English, N being the number of intervals, and Enter or Space on its summary opens the table with the same points

#### Scenario: Reduced motion
- **WHEN** the browser reports `prefers-reduced-motion: reduce`
- **THEN** switches, the navigation and other controls change state without a transition

### Requirement: Declared browser support
The web interface SHALL support Chrome and Edge 111 and later, Firefox 114 and later, and Safari 16.4 and later. The build SHALL set this target explicitly in its configuration. CSS features that are not Baseline "widely available" for that target SHALL be used only behind `@supports`, with a fallback that keeps the page usable.

#### Scenario: Build target
- **WHEN** the frontend is built
- **THEN** the build configuration names Chrome 111, Edge 111, Firefox 114 and Safari 16.4 as its target

#### Scenario: Feature outside the target
- **WHEN** a style uses a feature that one of the target browsers lacks, such as `light-dark()` or `:has()`
- **THEN** the feature is inside an `@supports` block and the rule outside it gives a usable result in that browser

### Requirement: RF-11 RF-14 Summary bar
When a session is open, the web interface SHALL show a summary bar above the page content with the device count, the end-host count, and the latest discovery run with its time and status. It SHALL use only existing endpoints: the device list total, the host search total with no query, and the latest run. The device count and the latest run SHALL be refreshed on load, on every page change and every 60 seconds. The end-host count SHALL be refreshed on load and on page change, and not periodically. No refresh SHALL happen while the page is hidden; when it becomes visible again, the bar SHALL refresh the three values once. When the discovery page sees the run it follows finish, the bar SHALL refresh the three values once, with no other request. A count that cannot be loaded SHALL be shown as "no data" with its icon, not as zero, and SHALL NOT hide the other counts. The run status SHALL be shown in words with its icon. The bar SHALL be a labelled region that screen readers can reach, its values SHALL NOT be announced on every refresh, no address or identifier of an end host SHALL appear in a URL, and all its text SHALL come from the Spanish and English translation files.

#### Scenario: Lab counts
- **WHEN** the administrator opens any page after the end-to-end lab run
- **THEN** the bar shows the number of lab devices, the number of end hosts, and the latest run marked as completed with its time

#### Scenario: Periodic refresh
- **WHEN** a page stays open and visible for 60 seconds
- **THEN** the device count and the latest run are requested again, and the end-host count is not

#### Scenario: Page change
- **WHEN** the administrator moves to another page
- **THEN** the three values are requested again

#### Scenario: Hidden tab
- **WHEN** the browser tab is hidden for several minutes and then shown again
- **THEN** no request is sent while it is hidden, and the device count, the end-host count and the latest run are each requested once when it is shown

#### Scenario: Run finished on the discovery page
- **WHEN** the administrator stays on the discovery page while the run it follows finishes
- **THEN** the device count, the end-host count and the latest run are each requested once, and the bar shows the new values without waiting for its next refresh

#### Scenario: Count not available
- **WHEN** the host search fails with an error other than 401
- **THEN** the end-host count shows "no data" with its icon, and the device count and the latest run are still shown

#### Scenario: No run yet
- **WHEN** no discovery run exists
- **THEN** the bar says that no run has been made yet

#### Scenario: Nothing in the address bar
- **WHEN** the summary bar loads the end-host count
- **THEN** the request is the existing POST search with no query, and the page URL is unchanged

## MODIFIED Requirements

### Requirement: Application shell
The web interface SHALL provide a common layout with the application name, a side navigation for the sections, a summary bar and a status indicator that shows whether the API is reachable, based on the health endpoint. Each navigation entry SHALL show a project-owned inline SVG icon, hidden from assistive technologies, and its visible text, which SHALL be its accessible name. The entry of the current page SHALL be marked with `aria-current="page"` and an indicator that does not rest on colour alone. On narrow screens the navigation SHALL collapse behind a button that is labelled in words, uses `aria-expanded` and `aria-controls`, and stays in the keyboard order. Choosing an entry SHALL close the collapsed menu, and the menu's links SHALL stay in the normal Tab order.

#### Scenario: API reachable
- **WHEN** the web interface loads and `GET /api/health` answers 200
- **THEN** the status indicator shows that the service is available, in words and with its icon

#### Scenario: API unreachable
- **WHEN** the web interface loads and the health request fails or answers 503
- **THEN** the status indicator shows that the service is unavailable, in words and with its icon, without a technical error trace

#### Scenario: Navigation names
- **WHEN** a screen reader lists the links of the main navigation
- **THEN** each link is announced by its translated text only, and the link of the current page is announced as the current page

#### Scenario: Narrow screen
- **WHEN** the interface is shown on a screen narrower than the navigation breakpoint
- **THEN** the navigation is hidden behind a menu button that says whether it is expanded, opening it with the keyboard shows the links in the Tab order, and choosing a link opens that page and closes the menu

#### Scenario: Wide screen
- **WHEN** the interface is shown on a wide screen
- **THEN** the navigation is always visible beside the content and no menu button is shown

### Requirement: RF-21 Topology page
The web interface SHALL provide a topology page, reachable from the navigation, that draws the topology with an automatic layout. It SHALL include:
- nodes drawn as cards with the node's name and an icon per node type and, for a managed node whose vendor is in the device list, the vendor with its observed or inferred mark; a node without that value shows no vendor;
- links drawn with right angles, each with a line of its own: no two links share a stretch of line, so a dashed line is never read as a solid one;
- labels that stay legible when the map is fitted to its container, with expanded groups laid out on several rows when one row would make them too small;
- a layout that, for the same topology and the same filter and group state, places every node in the same position on every load, with managed nodes as roots, and a button that applies that layout again;
- expanded groups drawn inside a container node, and collapsed groups drawn as one node;
- a legend of node types (managed, unmanaged, ambiguous, group) and of the three link classes (confirmed from both ends, seen from one side, mutual report with different ports), each told apart by line style, the link to a collapsed group, plus the inferred identity of the remote end as a mark that has no line style of its own;
- a detail panel for the selected node or link, with its provenance and methods, and a link to the device detail for a managed node;
- a filter that hides stale elements;
- groups collapsed by default, which can be expanded and collapsed again;
- a table view of the same nodes and links as an alternative to the map.

The vendors SHALL be read from the existing device list, page by page until its total is reached; if that list cannot be loaded, the map SHALL be shown without vendors. Every control, the panel, the legend and the table SHALL be usable with the keyboard, the legend SHALL be text that screen readers can read, and the map SHALL have a text label. Inferred identities SHALL be marked as inferred, and all text SHALL come from the Spanish and English translation files.

#### Scenario: Confirmed and one-sided links
- **WHEN** the topology of the lab is shown
- **THEN** the link between `lab-sw-01` and `lab-sw-03` is drawn as confirmed, the links to `lab-sw-02` and `srx-01` as seen from one side, and the legend explains both styles

#### Scenario: Legend of the link classes
- **WHEN** the topology page is shown in Spanish or in English
- **THEN** the legend names confirmed from both ends, seen from one side and mutual report with different ports, each with its line style in words, names the link to a collapsed group with its line style in words, and names the inferred identity of the remote end as a mark without a line style

#### Scenario: Vendor on a managed node
- **WHEN** the topology of the lab is shown and the device list holds `srx-01` with an inferred vendor
- **THEN** the card of `srx-01` shows its vendor marked as inferred, and the cards of unmanaged nodes show no vendor

#### Scenario: Device list not available
- **WHEN** the device list request fails with an error other than 401
- **THEN** the map, the panel and the table are shown, and no card shows a vendor

#### Scenario: Stable layout
- **WHEN** the topology page is loaded twice with the same topology
- **THEN** every node is in the same position both times

#### Scenario: Rearrange
- **WHEN** a node has been dragged and the user presses the rearrange button with the keyboard
- **THEN** every node returns to the position of the automatic layout and the map is fitted to its container

#### Scenario: Expanded group
- **WHEN** the phones' group of `lab-sw-03` is expanded
- **THEN** the four phones are drawn inside one container node labelled with the group, and collapsing it draws one group node again

#### Scenario: No shared stretch of line
- **WHEN** the map is drawn with the phone groups collapsed or expanded
- **THEN** no two links run along the same stretch of line, parallel stretches of different links stay apart, and no link runs through a card or across a container's label

#### Scenario: Legible labels in a large expanded group
- **WHEN** two groups of eight phones are expanded and the map is fitted at 1440 px
- **THEN** each group's members are laid out on several rows inside its container and the labels are drawn at 9 px or more

#### Scenario: Detail of a managed node
- **WHEN** the node of `lab-sw-03` is selected on the map or in the table
- **THEN** the panel shows its name, its neighbour table states and its links, with a link to its device detail page

#### Scenario: Detail of a link
- **WHEN** a link is selected
- **THEN** the panel shows its classification, the entries that support it with their last seen times and staleness, and the inferred identity of the remote end with its methods

#### Scenario: Collapsed group
- **WHEN** the page opens
- **THEN** the four phones of `lab-sw-03` are one group node showing the count 4, and expanding it from its panel or from the table shows the four phones

#### Scenario: Stale filter
- **WHEN** the stale filter is switched on
- **THEN** stale nodes and links are hidden from the map and the table, and switching it off shows them again, marked as stale

#### Scenario: Keyboard and table
- **WHEN** a user without a pointer opens the page
- **THEN** they can reach the filter, the group controls, the zoom, fit and rearrange buttons, the legend and the table with the keyboard, select any node or link from the table, and read its panel

#### Scenario: Device without known adjacencies
- **WHEN** the topology holds a managed node with no links, such as `srx-01` discovered alone
- **THEN** the map and the table show it as an isolated node with the text "sin adyacencias conocidas" in Spanish or "no known adjacencies" in English, and its panel explains that no device reported an adjacency with it over LLDP or CDP, which does not mean it is disconnected

#### Scenario: Ceiling reached
- **WHEN** the API answers 422 with the reason `topology_limit`
- **THEN** the page shows a message with the element count and the ceiling instead of the map

#### Scenario: Both languages
- **WHEN** the language is switched on the topology page
- **THEN** the legend, the panel, the controls, the cards and the table change language, and the locale test fails if a key is missing in either file
