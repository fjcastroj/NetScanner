## 1. Visual base (design D1, D2, D3, D4)

- [x] 1.1 Write the tests first:
  - `frontend/src/theme.test.ts`: the contrast contract of design D3, failing with the pair's name;
  - a build-target test that reads `vite.config.ts` and expects `chrome111`, `edge111`, `firefox114` and `safari16.4`.
- [x] 1.2 Set `build.target` in `frontend/vite.config.ts`, and add `<meta name="color-scheme" content="light dark">` to `frontend/index.html`
- [x] 1.3 Reorganise `frontend/src/index.css` into sections and add the tokens of design D1:
  - raw light and dark values, semantic tokens, and one dark media block;
  - `color-scheme` on `:root`;
  - `--ok` and `--bad` (now `--error`) with dark values;
  - NetFlow and provisional marks on tokens;
  - provisional darkened until it passes on surface-2;
  - no fixed colours left outside the token section.
- [x] 1.4 Add the common `:focus-visible` ring, its `forced-colors` adaptation, and the `prefers-reduced-motion: reduce` rule that removes transitions
- [x] 1.5 Write `frontend/src/icons.tsx` with the licence header:
  - path data drawn for the project;
  - React icons with `aria-hidden` and `focusable="false"`;
  - the data-URI function.

  Write `StatusMark` (icon + word + colour) with its tests in both languages
- [x] 1.6 Use `StatusMark` in the service status indicator, keeping its role and label; update the affected `App.test.tsx` expectations only where markup changes
- [x] 1.7 Run frontend lint, test and build as uid 1001 and record the exit codes. Check contrast (the test), and keyboard focus on the login page and the shell
  - Done in commit `7745aee`: lint 0, test 0 (152 tests), build 0. The contrast test checks 82 pairs; the lowest are 4.77:1 for text, 3.14:1 for non-text and 5.74:1 on coloured backgrounds.
  - **Deferred to the final group (task 5.5):** the keyboard focus check. It is done with Playwright on the lab when the author authorises starting it, together with the screenshots. This task stays open until then.
  - Closed with the walk-through run on commit `dc6b43b` (task 5.5): the focus on the login page and the shell passed.

## 2. Side navigation and summary bar (design D6, D7)

- [x] 2.1 Write the tests first:
  - the navigation links are named by their text only, with icons hidden;
  - the current link has `aria-current="page"`;
  - the menu button has `aria-expanded` and `aria-controls`, opens and closes, closes on link choice and on Escape, and Escape returns focus to it;
  - Spanish and English.
- [x] 2.2 Implement the side navigation in `App.tsx` and its CSS: icons, current-page bar, and the collapse under 48 rem
- [x] 2.3 Write the summary bar tests first, with fake timers and a fetch stub:
  - lab counts and the latest run status in words;
  - devices and runs refreshed at 60 s, hosts not;
  - all three refreshed on page change;
  - nothing while hidden, one refresh of the three values on `visibilitychange` to visible;
  - "no data" on a failed count, with the others still shown;
  - no run yet;
  - the host count sent as POST with no query, and the URL unchanged;
  - no `aria-live`.
- [x] 2.4 Implement `SummaryBar` and add its texts to `es.json` and `en.json`
- [x] 2.5 Run frontend lint, test and build as uid 1001 and record the exit codes. Check the keyboard walk-through of the menu (wide and narrow), the focus, and the accessible names of the menu, the bar and the status
  - Done: lint 0, test 0 (167 tests), build 0. The accessible names of the menu, the bar and the status are checked by `shell.test.tsx` and `App.test.tsx`. In `hosts.test.tsx`, the count of page searches leaves out the bar's `{"limit": 1}` request.
  - **Deferred to the final group (task 5.5):** the keyboard walk-through of the menu (wide and narrow) and the visible focus, with Playwright on the lab. This task stays open until then.
  - Closed with the walk-through run on commit `dc6b43b` (task 5.5): the menu with the keyboard, wide and narrow, and the visible focus passed.

## 3. Topology map (design D8, D9)

- [x] 3.1 Update `topology.test.tsx` where class strings are compared, so each test checks the classes that carry its claim (design D9). Add tests first for:
  - the inferred-identity end classes;
  - the group container and the members' `parent`;
  - vendor text with its mark on managed nodes only;
  - no vendor when the device list fails or the value is absent;
  - device list pagination until `total`;
  - layout options (`breadthfirst`, sorted managed roots, `animate: false`, `fit: false`, fixed bounding box) and the same element order on two loads;
  - the rearrange button reachable by keyboard, running the layout and fitting;
  - the legend's three link classes, the end mark and its line styles in words, in both languages.
- [x] 3.2 Extend `topology/elements.ts`: sorted elements, the container node, `parent`, the end classes and vendor labels. Keep it pure
- [x] 3.3 Rework `TopologyPage.tsx`:
  - load the device list;
  - a style built from tokens, rebuilt on a colour-scheme change;
  - cards with icons;
  - taxi links and end marks;
  - the `breadthfirst` layout;
  - the rearrange button;
  - the new legend;
  - new texts in `es.json` and `en.json`.
- [x] 3.4 Update the topology map line in `openspec/config.yaml` from `cose` to `breadthfirst`, with the reason of design D8
- [x] 3.5 Run frontend lint, test and build as uid 1001 and record the exit codes. Check keyboard access to the controls, legend and table, the focus, and the accessible names of the legend and the map label
  - Done: lint 0, test 0 (202 tests), build 0. `topology.test.tsx` checks the keyboard order of the controls (including "Rearrange map"), the accessible names of the legend and the map label, and the legend in both languages. `layout.test.ts` measures the layout with the real Cytoscape: stable positions, no overlaps, neighbours under their switch, and arcs for links within a row.
  - **Deferred to the final group (task 5.5):** the keyboard walk-through and visible focus on the lab, and the visual check of the arcs and containers. This task stays open until then.
  - Closed with the walk-through run on commit `dc6b43b` (task 5.5): the map controls, legend and tables with the keyboard, the label size on the fitted map, collapsed and expanded, and the map screenshots, reviewed by the author, passed.

## 4. Cards, lists and tables on every page

- [x] 4.1 Restyle the shared classes (`.card`, tables, `.badge-*`, `.provenance`, `.notice`, forms, buttons, `.switch`) on tokens, without changing markup that tests rely on (`data-testid`, `data-field`, `details`, roles)
  - Done with no markup change. Buttons are secondary by default and a form's submit button is the primary action. Table headers sit on `surface-2`. An invalid field gets a thicker border as a second cue. Stale neighbour rows use muted text instead of opacity, so their contrast stays checked. The contrast test now covers `warn-text` on every surface (88 pairs).
- [x] 4.2 Use `StatusMark` for the run statuses (discovery) and monitoring statuses, keeping their current words; update tests only where markup changes
  - Done: `statusStates.ts` maps run statuses (shared with the summary bar) and monitoring statuses (current ok, not current warning, no sample no data). New tests in `pages.test.tsx` and `monitoring.test.tsx` check the word, the mark and the hidden icon; the existing text checks were unchanged.
- [x] 4.3 Check each page in Spanish and English (settings, discovery, devices, device detail, end hosts, monitoring, traffic):
  - observed, inferred, estimated, source, provisional and stale marks keep their text;
  - the provenance disclosure opens with the keyboard;
  - no URL carries end-host data.
  - Done by the existing page tests in both languages, which still pass unchanged: the marks keep their words, the provenance disclosure is a native `details` element, and the end-host tests check that no query or detail reaches the URL, history state or storage.
- [x] 4.4 Run frontend lint, test and build as uid 1001 and record the exit codes. Check keyboard and focus on every page
  - Done: lint 0, test 0 (206 tests), build 0.
  - **Deferred to the final group (task 5.5):** the keyboard walk-through and visible focus on every page, with Playwright on the lab. This task stays open until then.
  - Closed with the walk-through run on commit `dc6b43b` (task 5.5): the keyboard and focus on every page and the narrow-screen checks at 390 and 320 px passed.
- [x] 4.5 Make the scroll container of every table reachable with the keyboard: `TableScroll` wraps each table in a region with `tabindex="0"` and an accessible name (the translated title of its card or section), with the common focus ring drawn inside
  - Done, asked by the author after group 4 (Modern Web Guidance, responsive-table). `TableScroll.test.tsx` checks the region, its name, its focus and its CSS, and that every table of the pages is wrapped; `pages.test.tsx` and `topology.test.tsx` check the names in Spanish and English. Lint 0, test 0 (209 tests), build 0.

## 5. Full checks, docs and closing

- [x] 5.1 Run every CI step as uid 1001 and record each suite's number of tests:
  - ruff check and format;
  - backend tests;
  - scripts tests;
  - frontend lint, test and build;
  - headers;
  - confidentiality `--all`;
  - gitleaks;
  - `openspec validate --all --strict`.
  - Done on commit `9266e33`, in ephemeral containers with no network (network only to install the tools beforehand), as uid 1001:
    - ruff check 0 and ruff format 0 (410 files);
    - backend 1619 passed, exit 0, with PostgreSQL 17 and the SNMP lab required;
    - scripts 396 passed, exit 0;
    - frontend lint 0, test 0 (209 tests in 15 files), build 0;
    - headers `--all` 0 and confidentiality `--all` 0;
    - gitleaks: 117 commits, no leaks, exit 0;
    - `openspec validate --all --strict`: 24 passed, exit 0.
  - The PostgreSQL container shares its network namespace with the test container. Its initdb must use `--auth-host=scram-sha-256`. With the image default, a connection from 127.0.0.1 is trusted, and the two wrong-password tests fail (200 instead of 503); in CI the connection comes through the published port.
  - The stack test (`scripts/stack_test.py`) was not run: it builds and starts its own stack, which needs the author's authorisation.
- [x] 5.2 Update the README's browser note with the declared target, and add a `CHANGELOG.md` entry
  - Done: README section "Web interface" (browsers, accessibility) and a "Changed" entry under Unreleased in the changelog.
- [x] 5.3 If any group was left unfinished at the deadline (design D10), move its tasks to a follow-up change and reduce the delta spec to what was built
  - Not applicable: every group was finished before the deadline, so no task moves to a follow-up change and the delta spec stays whole.
- [x] 5.4 Propose, without running it, a reproducible way to take screenshots for the report from the lab only (snmpsim and synthetic data), saving them outside the repository
  - Approved by the author (option a: the author runs the command). `scripts/ui_walkthrough.py` runs in an ephemeral `mcr.microsoft.com/playwright/python:v1.49.0-noble` container as uid 1001, against the author's running stack, and only reads from it:
    - every request other than GET is aborted and fails the run, except the login, the logout and the two end-host queries (search and detail), which carry the address in the body;
    - the password comes through standard input and is never printed;
    - a screenshot is refused, and the run fails, when the page shows a device name that does not start with `lab-` or an address outside the lab and documentation ranges;
    - images and `report.json` go to `C:\desarrollos\NetScanner-capturas\`.
  - `scripts/tests/test_ui_walkthrough.py` checks the guard, the lab-data rules and the password handling (35 tests). A smoke run on a synthetic page in the same image, with no network, checked the guard, the Tab walk and a refused screenshot.
- [x] 5.5 Only with the author's authorisation to start the lab: run the keyboard checks of every group with Playwright on the lab stack (snmpsim and synthetic data):
  - focus on the login page and the shell (task 1.7);
  - the menu, the summary bar, the map controls, the legend and the tables;
  - the screenshots of task 5.4, saved outside the repository.

  Then close task 1.7 and the open keyboard checks of the other groups.
  - Done by the author on commit `dc6b43b`, with `scripts/ui_walkthrough.py` against the lab stack: exit 0, 66 of 66 checks passed, 34 screenshots saved outside the repository and reviewed by the author, and no forbidden request. Tasks 1.7, 2.5, 3.5 and 4.4 are closed with it.
