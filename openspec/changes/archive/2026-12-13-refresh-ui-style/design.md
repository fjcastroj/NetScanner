## Context

The interface is React 19 with react-router, react-i18next and Vite 8. It has nine pages under `frontend/src/pages/` and one shared component of its own, `Provenance.tsx`, which shows the observed and inferred marks, the age, the stale mark and the provenance disclosure. All styling is one global `frontend/src/index.css` (699 lines) with a few custom properties on `:root` and a `prefers-color-scheme: dark` block.

The inventory of this change (group 0) found:

- **Colours.**
  - In dark mode, `--ok` and `--bad` keep their light values: 3.7:1 and 3.0:1 on cards.
  - The NetFlow and "provisional" marks use fixed colours: 2.3:1 and 3.3:1 on dark cards.
  - The topology legend and the Cytoscape style use fixed colours.
- **Missing rules.**
  - No common `:focus-visible` style: only the switch has one.
  - No `prefers-reduced-motion` rule, although the switch has transitions.
  - No `color-scheme`.
- **Shell and map.**
  - Navigation is a text-only list that becomes a full-width block under 640 px.
  - The map uses `cose`, which is randomised: positions change on every load. Links are `bezier` curves, and expanded group members float free.
- **Headers.** There is no Content-Security-Policy. nginx sends `nosniff`, `X-Frame-Options DENY` and `Referrer-Policy no-referrer`.
- **Browser target.** Nothing declares one. Vite 8's default `baseline-widely-available` target is Chrome and Edge 111+, Firefox 114+ and Safari 16.4+.
- **Tests.** They find elements by role and name, `data-testid` and `data-field`. `topology.test.tsx` compares Cytoscape element classes with exact strings.

Decisions of the author after group 0:

- declare that browser target and set it explicitly;
- the legend shows the three real link classes plus inferred identity as an end mark;
- vendors come from `GET /api/devices`;
- the layout is `breadthfirst` with managed roots, groups go in containers, and a rearrange button is added;
- the summary bar follows the refresh rules in the spec;
- the accessibility gaps above are fixed in this change;
- the base palette of group 0 is approved.

Guidance consulted: Modern Web Guidance (`dark-mode`, `navbar`; searches on focus, reduced motion, contrast and navigation drawers).

## Goals / Non-Goals

**Goals:**
- One token set, applied to every page, in light and dark mode, meeting WCAG 2.2 AA contrast. The automated test in D3 checks it.
- An icon side navigation that collapses on narrow screens, and a summary bar built on existing endpoints.
- A map that is easier to read and stable: card nodes, right-angle links, group containers, and a legend of the real link classes.
- No change of behaviour. Every existing test keeps passing, or is updated only where a class name or the markup structure changes, and keeps what it proves.

**Non-Goals:**
- No new endpoint, API field, stored data or migration.
- No new library and no runtime dependency.
- No manual theme switch.
- No CSP or header change.
- No restyling of the uPlot chart internals beyond the colours it already takes.
- No modernisation of unrelated code.

## Decisions

### D1. Tokens in plain custom properties, switched by media query — Decision

`:root` holds raw values (`--c-*-light`, `--c-*-dark`) and semantic tokens:

- surfaces: `--bg`, `--surface`, `--surface-2`;
- text: `--text`, `--muted`;
- borders: `--border`, `--border-strong`;
- accent and focus: `--accent`, `--accent-text`, `--focus`;
- states: `--ok`, `--warn`, `--error`, `--nodata`, `--warn-bg`, `--warn-text`;
- marks: `--observed`, `--inferred`, `--netflow`, `--provisional`;
- layout: `--space-1` to `--space-6`, `--radius-s`, `--radius-m`, `--radius-pill`, `--shadow-1`, `--shadow-2`, and the type scale.

The semantic tokens point at the light values. One `@media (prefers-color-scheme: dark)` block on `:root` repoints them to the dark values. `color-scheme: light dark` on `:root` and the `<meta name="color-scheme">` let form controls and scrollbars follow.

The approved values (light / dark):

| Token | Light | Dark |
|---|---|---|
| bg | `#f5f7fa` | `#12161c` |
| surface | `#ffffff` | `#1b2129` |
| surface-2 | `#eef1f5` | `#232a34` |
| text | `#1a2230` | `#e6eaf0` |
| muted / nodata | `#556070` | `#9aa4b1` |
| border-strong | `#7b8594` | `#6b7686` |
| accent / focus | `#1d5fd6` | `#8ab4ff` |
| accent-text | `#ffffff` | `#12161c` |
| ok | `#18794e` | `#4cc38a` |
| warn | `#b54708` | `#f0a35e` |
| error | `#b42318` | `#ff8a80` |
| observed | `#1f6f8b` | `#7cc4de` |
| inferred | `#8a5a00` | `#e8b860` |
| netflow | `#6d28d9` | `#b79cff` |
| provisional | darker than `#a16207`, at least 4.5:1 on surface-2 | `#e0b53a` |

The observed and inferred values are today's, unchanged.

Alternatives:

- **`light-dark()`.** Not available in Chrome 111 to 122 or Safari 16.4 to 17.4, which are in the target (D2), so it would need a fallback anyway. Discarded for this target.
- **CSS modules or a CSS-in-JS library.** A tooling change, or a new dependency, with no gain for one stylesheet. Discarded.
- **Keeping per-page colours.** That is the cause of the dark-mode gaps. Discarded.

The stylesheet stays one file, reorganised into sections (tokens, base, layout, components, pages). It does not use CSS nesting, which needs Chrome 112.

### D2. Explicit browser target — Decision

`vite.config.ts` sets `build.target: ['chrome111', 'edge111', 'firefox114', 'safari16.4']`, which also drives `cssTarget`. The web-ui spec declares the same versions, and the README's browser note is updated.

Inside the target: custom properties, grid, `:focus-visible`, `:where()`/`:is()`, logical properties, `dvh`, `color-mix()`, container queries and `forced-colors`.

Outside it, and so only behind `@supports` with a fallback, or not used:

- `light-dark()`;
- `:has()` (Firefox 121);
- CSS nesting;
- the Popover API;
- anchor positioning;
- `@starting-style`.

Alternative: keep the implicit default. It would move silently when Vite updates its Baseline date, so it was discarded at the author's request.

### D3. Contrast checked by a test — Decision

A Vitest test reads `index.css` and extracts the light and dark values of the semantic tokens. It computes the WCAG 2.x contrast of each pair:

- text and mark tokens (text, muted, accent, ok, warn, error, observed, inferred, netflow, provisional, and warn-text on warn-bg) against bg, surface and surface-2: at least 4.5:1;
- border-strong and focus against the same surfaces: at least 3:1;
- accent-text on accent: at least 4.5:1.

It fails naming the pair. This makes the approved palette a checked contract, not a one-off calculation.

Alternative: a manual table in the docs. It goes stale silently. Discarded.

### D4. Status marks: icon + word + colour — Decision

One small `StatusMark` component renders a status: an inline SVG icon (`aria-hidden="true"`, `focusable="false"`), the translated word, and the state's colour token. The four states and their icons:

- ok: a check in a circle;
- warning: a triangle with an exclamation mark;
- error: a cross in a circle;
- no data: a dashed circle.

It is used by the service status, the summary bar, run statuses and monitoring statuses. Existing marks (`Provenance`, `badge-*`) keep their text, and get borders and line styles from tokens: dashed for estimated, dotted for provisional, as today.

### D5. Project-owned inline SVG icons — Decision

`frontend/src/icons.tsx` starts with the project licence header and holds the path data of every icon, drawn for this project on a 24-unit grid with `currentColor`. It exports:

- React components for the navigation and the status marks: `<svg aria-hidden="true" focusable="false">`;
- a function that returns an `svg+xml` data URI with a given colour, for Cytoscape node icons (D8).

Alternative: an icon library (Lucide, Heroicons). A new dependency, and copied third-party drawings would need their licence. Discarded by the dependency rule.

### D6. Side navigation that collapses with a disclosure button — Decision

A `<nav aria-label>` holds one `<ul>` of `NavLink`s. Each link holds an icon from D5 and its visible translated text, which is the accessible name. `NavLink` already sets `aria-current="page"`. The CSS adds a 3 px inline-start bar and bold text to the current entry, so it does not rest on colour, and the bar has at least 3:1 contrast.

Under a breakpoint of 48 rem:

- a "Menu" button with an icon and visible text, `aria-expanded` and `aria-controls`, shows or hides the list;
- choosing a link or pressing Escape closes it, and Escape returns focus to the button;
- the links stay in the normal Tab order; there is no menu role and no arrow-key handling (Modern Web Guidance, `navbar`).

Above the breakpoint, the button is hidden and the list is always shown.

Alternatives:

- **Popover with anchor positioning,** as the `navbar` guide suggests. The Popover API is Baseline "newly available" (2025) and outside the target, so it would need a polyfill (a dependency) or a manual fallback. Discarded.
- **`<details>`/`<summary>`.** The guide advises against it for site navigation, because screen readers announce it inconsistently. Discarded.
- **Script measuring whether the row fits,** as the guide does. A side menu has a fixed width, so a media query is enough. Discarded as unnecessary.

### D7. Summary bar on existing endpoints — Decision

A `SummaryBar` component rendered by `Layout` when a session is open. Its markup is `<section aria-label>` with a `<dl>`, and it has no `aria-live`, so refreshes are not announced. It shows three values:

| Value | Request | Refresh |
|---|---|---|
| Devices | `GET /api/devices?limit=1` → `total` | load, page change, every 60 s |
| End hosts | `POST /api/hosts/search` with `{"limit": 1}` → `total` | load, page change, shown again, run finished |
| Latest run | `GET /api/runs?limit=1` → first item, its status and time | load, page change, every 60 s |

How it refreshes:

- Page change is `useLocation().pathname`.
- A 60 s interval does nothing while `document.visibilityState === 'hidden'`.
- On `visibilitychange` back to visible, it fetches the three values once, so a page change made while hidden is caught up.
- When the discovery page, which already polls the run it follows every 2 s, sees that run finish, it dispatches a window event (`runEvents.ts`), and the bar fetches the three values once. The event makes no request of its own; while the page is hidden the bar ignores it, and the refresh on showing the page covers it.
- Each value fails on its own and shows "no data" with its icon, never zero.
- A 401 follows the existing session-expiry path.
- The host count goes through the existing POST search with no query, so nothing about end hosts reaches a URL.

Alternatives:

- **A new `/api/summary` endpoint.** It would save two requests, but it is not needed: all three values exist. Discarded under "no new endpoints".
- **Refreshing hosts every 60 s.** The server recomputes every host on each call. Discarded at the author's request.

### D8. Map: cards, routed right-angle links, stable breadthfirst layout, containers — Decision

**Layout.** Cytoscape's built-in `breadthfirst` layout, which needs no extension, replaces `cose`:

- `roots` are the managed nodes, sorted by id;
- elements are passed sorted by id, and `depthSort` orders each row by a sort key: first the anchor (the position of the managed device a node hangs from, so neighbours sit under their own switch), then the group, so group members are kept together;
- `animate: false`, `fit: false`, and a fixed `boundingBox` computed from the widest row, so model positions do not depend on the container's size;
- `cy.fit()` sets the viewport afterwards.

With the same topology, filter and group state, the positions are the same on every load. A "Rearrange map" button runs the same layout again, then fits. It is a plain `<button>` in the controls group.

Links between two nodes of the same row (managed devices linked to each other) cannot turn between rows, and a straight line would cross the cards in between. They get the class `same-row` and are drawn as `unbundled-bezier` arcs, higher the farther apart their ends are (`sameRowArc`), so they clear those cards. `layout.test.ts` measures all this with the real Cytoscape in headless mode.

`openspec/config.yaml`'s stack line, which names `cose` as the decided layout, is updated to `breadthfirst` with this reason: `cose` is randomised and does not suit right-angle links.

**Nodes.** A round-rectangle card of fixed width with:

- a left-aligned label: the name, then for managed nodes "vendor · observed" or "vendor · inferred", in the translated words;
- the icon of its kind (managed, unmanaged by role, ambiguous, group) as `background-image`, a data URI from D5, coloured with the current theme token;
- shapes and borders that keep telling kinds apart without colour, as today: isolated has a dashed border, ambiguous a double border, stale reduced opacity.

**Vendors.** They come from `GET /api/devices`, paginated with `limit=500` until `total` is reached. They are keyed by device id and joined on `node.device_id`. A node with no vendor value, or with state absent or unknown, shows no vendor. If the list fails, the map shows no vendors. This is a second request on the topology page only, with no end-host data in it.

**Rows and routes.** After the layout runs, `arrangeRows` places every row again, compactly and centred. The members of an expanded group form a grid inside their container. Of all column counts, it picks the one whose whole map best fits the map's shape at 1440 px (about 800 × 560 px). So a large group goes on several rows instead of shrinking every label. The container's label is under its box. Card labels are 13 px in the model; the page records the size they are drawn at (`data-label-px`), and `layout.test.ts` requires 9 px or more when fitted, also with two groups of eight expanded.

`routeLinks` then gives every link between rows a path of its own, drawn as Cytoscape `segments` (`edge-distances: node-position`) with manual endpoints:

- a port of its own on each card it touches;
- a lane of its own in the gap below the upper row, which grows with the number of links that cross it;
- a link to a member below a container's first row comes down beside the container, in a strip that is also as wide as its links need, and enters through the gap above that member's row. It uses the side that has another item of the row when only one side has one, so no strip is added at the edge of the map; otherwise the side nearer the member's column.

Routes keep about 24 px from the border of an expanded group, beside it and above it.

Taxi links alone could not do this: Cytoscape computes them from node centres, so two links of one card shared their first stretch, and overlapping dashed lines looked solid, the style of "confirmed". `overlappingSegments` is the check that no two links share a stretch; the tests also check that parallel stretches stay apart and that no route crosses a card. A dragged node drops its routes back to taxi lines until "Rearrange map".

**Links.** `curve-style: taxi` with `taxi-direction: downward` for links that have no route (a dragged node). The line styles stay:

- confirmed: thick and solid;
- seen from one side: dashed;
- mutual report with different ports: dotted.

An end whose identity is inferred (`identity[i].origin === 'inferred'`) gets a hollow circle as its source or target arrow shape, from the classes `inferred-source` and `inferred-target`. That is the "inferred identity" mark, and it changes no line style.

**Groups.** When a group is expanded, `toElements` adds a container node (`group-container`, labelled with the group label) and sets `parent` on its members. A collapsed group stays one node, as today.

**Theme.** The Cytoscape style is built from `getComputedStyle(document.documentElement)` tokens. It is rebuilt (`cy.style(...)`) on the `change` event of `matchMedia('(prefers-color-scheme: dark)')`, as the `dark-mode` guide requires for JS that reads the preference.

**Legend.** HTML text with `aria-hidden` swatches, as today:

- node types;
- the three link classes, each with its line style in words;
- the link to a collapsed group, thin and solid in the group colour, in words;
- the inferred-identity end mark;
- stale.

The map keeps `role="img"` with its counting label, and the tables stay the keyboard way through it.

Alternatives:

- **A layout extension** (dagre, elk). A new dependency. Discarded.
- **Keeping `cose`.** Unstable positions and tangled taxi links. Discarded by the author.
- **Fixed positions stored on the server.** A data-model change. Discarded.

### D9. Tests that depend on classes — Decision

`topology.test.tsx` checks exact class strings. Classes are only added (`inferred-source`, `inferred-target`, `group-container`). Each test that compared a full string is changed to check the classes that carry its claim, for example that the lab-sw-01–lab-sw-03 link has `confirmed` and not `one-sided`, so the test still proves what it did. New tests cover:

- the inferred end mark;
- the container and `parent` of expanded members;
- vendor labels;
- layout options and determinism;
- the rearrange button;
- the navigation names and collapse;
- the summary bar's refresh rules, with fake timers and `visibilitychange`;
- the contrast contract (D3);
- the build target.

### D10. Delivery order under the deadline — Decision

The change must close on Monday 14 December 2026. Tasks are ordered so that each group is complete and tested on its own:

1. visual base;
2. navigation and summary bar;
3. map;
4. other pages.

If time runs out, the change stops after the last finished group. The unfinished tasks are moved to a follow-up change before archiving, so the specs never claim what is not built.

## Impact on the data model and security

- **Data model.** None: no table, field, migration or API change.
- **URLs.** No end-host data in URLs. The host count uses the existing POST search with no query; the device list and runs carry no end-host data.
- **Headers.** No header added or removed.
- **Inline code.** No inline `<script>` or `<style>` element is added. React `style` attributes are not introduced for theming: theming goes through classes and tokens.
- **CSP note.** Cytoscape itself writes inline styles on its canvas, and node icons are `data:` URIs inside the canvas. If a future change adds a CSP, it will need `img-src data:` for those icons, and must account for Cytoscape's inline styles.
- **Load.** One more request on the topology page (device list), and three small requests per page change from the summary bar.

## Risks / Trade-offs

- [`breadthfirst` with compound nodes can overlap containers when members of different groups share a depth] → Members of one group are passed together and only link to one device, so they fill one run of the same depth. The lab topology (one group) is checked in a browser during review. If overlap appears with several groups, add spacing per depth (`spacingFactor`) before considering anything else. **Hypothesis**, verified on the lab stack.
  - **Outcome (map group):** not observed. Measured with the real Cytoscape in headless mode (`layout.test.ts`) on the lab topology with its group collapsed, expanded, and with two groups expanded: no two cards overlap, every container stays clear of other cards and containers, and its members stay together. The visual check on the lab stack stays in task 5.5.
  - **Outcome (task 5.5):** checked on the lab stack with the walk-through on commit `dc6b43b`; the author reviewed the map screenshots, collapsed and expanded.
- [Taxi links crossing cards on wide levels] → `taxi-turn` at mid-level and fixed card width. Checked on the lab stack. **Hypothesis**.
  - **Outcome (map group):** confirmed for links within one row, not between rows. Links between rows turn in the gap between the rows. But with every managed device on the first row, three lab links (lab-sw-01 to lab-sw-02, lab-dev-01 and lab-sw-03) join two cards of the same row, and lab-sw-01 to lab-sw-03 would cross lab-sw-02's card. Mitigation: these links are drawn as arcs over the row (`same-row`, `sameRowArc`). `layout.test.ts` checks that the arcs clear the cards in between. Whether an arc bends above or below the row is checked on the lab stack in task 5.5.
  - **Outcome (task 5.5):** the arcs bend above the row and clear the cards. Links between rows are now routed paths of their own (see "Rows and routes"), and taxi lines remain only after a node is dragged.
- [Contrast of a mark on an unforeseen surface, for example a badge inside a highlighted table row] → the D3 test covers every surface token, and no new surface colour may be added without a token.
- [Theme colours inside the canvas are not checked by the D3 test] → they come from the same tokens. Line styles and shapes, not colour, carry the meaning.
- [Visual regressions in pages not covered by markup tests] → role-based tests stay green, and each group's report includes a keyboard and focus walk-through on the lab stack.
- [Deadline] → D10.

## Migration Plan

Frontend only. Deploy by rebuilding the `web` image. Roll back by reverting the merge commit. No data to migrate.

## Open Questions

None. The four group-0 questions were decided by the author.
