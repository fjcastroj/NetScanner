## Why

The web interface works and is tested, but it grew page by page: one global stylesheet with hard-coded colours in places, text-only navigation, a topology map with curved links and loose group members, and a few accessibility gaps found in the inventory of this change (status colours that keep their light values in dark mode, fixed NetFlow and "provisional" colours under 4.5:1 in dark mode, no common focus style, no reduced-motion rule, no `color-scheme`). The screens will be shown in the report and at the defence, so they need one consistent visual base and those gaps closed, without changing what the interface does.

## What Changes

- **Visual base.** One set of CSS custom properties (colours for light and dark mode, type scale, spacing, radii, shadows, focus ring) applied to every page. `color-scheme: light dark` on `:root` and `<meta name="color-scheme" content="light dark">`. Dark mode stays automatic, by `prefers-color-scheme`.
- **Status marks.** ok, warning, error and no data each have a colour, an icon and a word; colour is never the only signal.
- **Accessibility fixes.**
  - `--ok` and `--bad` get dark-mode values.
  - The NetFlow and "provisional" marks use tokens, with at least 4.5:1 in both modes and on every surface.
  - One `:focus-visible` style for every focusable element, adapted to `forced-colors`.
  - `prefers-reduced-motion: reduce` removes transitions.
- **Browser target.** The web-ui spec declares Chrome and Edge 111+, Firefox 114+ and Safari 16.4+, and `vite.config.ts` sets `build.target` to those versions explicitly. CSS outside Baseline "widely available" for that target is used only behind `@supports`, with a fallback.
- **Side navigation.** Each entry gets its own inline SVG icon, hidden from assistive technologies, and its visible text stays the accessible name. The current page is marked with `aria-current="page"` and a non-colour indicator. On narrow screens the menu collapses behind a button with `aria-expanded` and `aria-controls`.
- **Summary bar.** A bar above the page content shows:
  - the device count;
  - the end-host count;
  - the latest discovery run with its status.

  It uses existing endpoints only: `GET /api/devices`, `POST /api/hosts/search` and `GET /api/runs`. Devices and the latest run refresh on load, on page change and every 60 s. End hosts refresh on load and on page change only, because the server recomputes every host on each call. Nothing refreshes while the tab is hidden.
- **Topology map** (Cytoscape stays):
  - card-like nodes with the name, an icon per kind and, for managed nodes, the vendor with its observed or inferred mark, taken from `GET /api/devices`;
  - right-angle links (`curve-style: taxi`);
  - the built-in `breadthfirst` layout with managed nodes as roots, stable across reloads with the same data, plus a keyboard-accessible button to rearrange the map;
  - expanded groups drawn inside a container node;
  - a legend for the three real link classes (confirmed from both ends, seen from one side, mutual report with different ports) told apart by line style, plus "inferred identity" as a mark on the remote end, with no line style of its own;
  - theme colours read from the CSS tokens.
- **Cards, lists and tables** on every page use the new style. The observed and inferred marks, the stale mark and the provenance disclosure keep their text, meaning and behaviour.

## Requirement IDs

- RF-21 [E] interactive map distinguishing observed and inferred: the map's look, layout and legend change; what it shows does not.
- RF-29 [E] origin and age shown in the UI: kept on every restyled value, and added to the vendor on map cards.
- RF-11 [E] device inventory: its count is shown in the summary bar.
- RF-14 [E] end-host inventory: its count is shown in the summary bar.
- RNF-12 [D] multilingual interface: every new text is in the Spanish and English files.

## Out of scope

- Changes of behaviour, API, data model or stored data. No new endpoint.
- New charts, new pages or new data on existing pages, except the vendor on map cards and the summary bar's counts, which come from existing endpoints.
- Changing or adding a library: Cytoscape 3.35.0 and uPlot 1.6.32 stay, and no runtime dependency is added. Icons are project-owned inline SVG.
- A manual light or dark theme switch.
- Adding, changing or removing HTTP security headers. There is no Content-Security-Policy today and this change adds none, but it adds no inline `<style>` or inline script either.
- A new link class: links are confirmed or seen from one side, and only the remote end's identity is inferred.
- Modernising code outside these screens.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `web-ui`:
  - a visual foundation with tokens, light and dark mode, status marks, focus, reduced motion and the declared browser target (added);
  - an application shell with an icon side navigation that collapses on narrow screens (modified);
  - a summary bar (added);
  - a topology page with card nodes, right-angle links, a stable layout with a rearrange button, group containers, vendor on managed nodes and the legend of the three link classes plus inferred identity (modified).

## Impact

- **Code.**
  - `frontend/index.html`, `frontend/vite.config.ts` and `frontend/src/index.css`;
  - `frontend/src/App.tsx`;
  - a new icon module and a new summary-bar component;
  - `frontend/src/pages/TopologyPage.tsx`, `frontend/src/topology/elements.ts` and the other pages, for class names only;
  - the translation files.
- **Tests.**
  - `topology.test.tsx` is updated wherever element classes change, and keeps what each test proves;
  - new tests cover the navigation, the summary bar and its refresh rules, the legend, the vendor on cards, layout stability and the rearrange button.
- **API, data model and backend.** No change.
- **Security.**
  - No data of end hosts in URLs: the host count uses the existing POST search with no query.
  - No new header and no inline script or style.
- **Docs.**
  - `CHANGELOG.md` and the README's browser note;
  - `openspec/config.yaml`, where the topology map line changes from `cose` to the built-in `breadthfirst` layout.
