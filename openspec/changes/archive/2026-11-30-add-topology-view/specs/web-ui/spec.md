## ADDED Requirements

### Requirement: RF-21 Topology page
The web interface SHALL provide a topology page, reachable from the navigation, that draws the topology with an automatic layout. It SHALL include:
- a legend of node types (managed, unmanaged, ambiguous, group) and link types (confirmed, seen from one side, mutual report with different ports);
- a detail panel for the selected node or link, with its provenance and methods, and a link to the device detail for a managed node;
- a filter that hides stale elements;
- groups collapsed by default, which can be expanded and collapsed again;
- a table view of the same nodes and links as an alternative to the map.

Every control, the panel and the table SHALL be usable with the keyboard, and the map SHALL have a text label. Inferred identities SHALL be marked as inferred, and all text SHALL come from the Spanish and English translation files.

#### Scenario: Confirmed and one-sided links
- **WHEN** the topology of the lab is shown
- **THEN** the link between `lab-sw-01` and `lab-sw-03` is drawn as confirmed, the links to `lab-sw-02` and `srx-01` as seen from one side, and the legend explains both styles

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
- **THEN** they can reach the filter, the group controls, the zoom and fit buttons and the table with the keyboard, select any node or link from the table, and read its panel

#### Scenario: Device without known adjacencies
- **WHEN** the topology holds a managed node with no links, such as `srx-01` discovered alone
- **THEN** the map and the table show it as an isolated node with the text "sin adyacencias conocidas" in Spanish or "no known adjacencies" in English, and its panel explains that no device reported an adjacency with it over LLDP or CDP, which does not mean it is disconnected

#### Scenario: Ceiling reached
- **WHEN** the API answers 422 with the reason `topology_limit`
- **THEN** the page shows a message with the element count and the ceiling instead of the map

#### Scenario: Both languages
- **WHEN** the language is switched on the topology page
- **THEN** the legend, the panel, the controls and the table change language, and the locale test fails if a key is missing in either file
