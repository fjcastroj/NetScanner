# web-ui Specification

## Purpose

Defines the NetScanner web interface shell and its language support, so that
every later screen is built on the same layout and translation mechanism.
## Requirements
### Requirement: Application shell
The web interface SHALL provide a common layout with the application name,
a navigation area for the future sections and a status indicator that shows
whether the API is reachable, based on the health endpoint.

#### Scenario: API reachable
- **WHEN** the web interface loads and `GET /api/health` answers 200
- **THEN** the status indicator shows that the service is available

#### Scenario: API unreachable
- **WHEN** the web interface loads and the health request fails or answers 503
- **THEN** the status indicator shows that the service is unavailable, without a technical error trace

### Requirement: RNF-12 Multilingual interface
All user-visible text in the web interface SHALL come from translation files
kept separate from the code, with Spanish and English provided. Adding a
language SHALL require only a new translation file and its registration in
the language list.

#### Scenario: Language selection
- **WHEN** the user selects English or Spanish in the language selector
- **THEN** all visible text changes to that language without reloading the page
- **AND** the choice is remembered in the browser for the next visit

#### Scenario: Default language
- **WHEN** a user opens the interface for the first time
- **THEN** the browser's preferred language is used if it is supported, otherwise Spanish

#### Scenario: Missing translation key
- **WHEN** a key exists in Spanish but not in English
- **THEN** an automated test fails and names the missing key

### Requirement: Configuration screen
The web interface SHALL provide a screen to edit seeds, allowed and excluded ranges, depth, the IP-MAC option and limits, and to replace the credential through password fields that are never filled with stored values.

#### Scenario: Credential already configured
- **WHEN** the configuration screen opens with a credential stored
- **THEN** it shows that a credential is configured, its version and update time, and empty secret fields

#### Scenario: Validation error
- **WHEN** the API rejects the settings
- **THEN** the screen shows the reason next to the field concerned

### Requirement: Discovery screen
The web interface SHALL let the administrator start a run, see it progress until it finishes, and see the list of past runs with their result.

#### Scenario: Run in progress
- **WHEN** a run is running
- **THEN** the screen refreshes its status and counts every few seconds and disables the start button

### Requirement: RF-11 RF-29 Inventory screens
The web interface SHALL show a device list and a device detail in which every value shows whether it was observed or inferred and how old it is, with the method and source available on demand, and stale values marked.

#### Scenario: Inferred model
- **WHEN** the detail of `srx-01` is shown
- **THEN** the model appears marked as inferred, and the method and evidence fragments are visible on demand

#### Scenario: Stale value
- **WHEN** a value has not been confirmed within the staleness period
- **THEN** it is marked as stale with its last seen time

### Requirement: Login screen
The web interface SHALL show a login screen whenever there is no valid session, with user name and password fields, the browser's password manager hints, and a generic message on failure; when no administrator exists it SHALL explain that the account is created from the server console.

#### Scenario: Wrong password
- **WHEN** the login fails
- **THEN** the screen shows a generic message that does not say whether the user name or the password was wrong, and the password field is emptied

#### Scenario: Too many attempts
- **WHEN** the API answers 429
- **THEN** the screen says when the next attempt is possible

### Requirement: Session expiry handling
When any API call answers 401, the web interface SHALL return to the login screen, discard the data shown, and after login return to the page that was open.

#### Scenario: Session expired while browsing
- **WHEN** the session expires and the administrator opens a device
- **THEN** the login screen appears, and after logging in the device page is shown

### Requirement: Logout
The header SHALL show the administrator's user name and a logout button that ends the session and shows the login screen.

#### Scenario: Logout
- **WHEN** the administrator presses logout
- **THEN** the login screen appears and the previous page cannot be reopened with the browser's back button without logging in again

### Requirement: RF-07 Interface monitoring
The web interface SHALL let the administrator switch monitoring on and off for each interface in the device detail, and SHALL provide a monitoring page that lists the monitored interfaces with their latest in and out rates, status, sample age and flags, showing whether each rate is observed or inferred, with all text in the translation files.

#### Scenario: Switching monitoring on
- **WHEN** the administrator switches monitoring on for an interface in the device detail
- **THEN** the switch shows the new state and the interface appears in the monitoring page

#### Scenario: Ceiling reached
- **WHEN** the API refuses a selection with the reason `monitor_limit`
- **THEN** the switch returns to off and a message gives the maximum number of monitored interfaces

#### Scenario: Unreliable rate
- **WHEN** a monitored interface's latest rate is inferred with the flag `unreliable`
- **THEN** the monitoring page marks it as inferred and unreliable, and the method and the reason are visible on demand

#### Scenario: No recent sample
- **WHEN** a monitored interface has status `not_current` or `no_sample`
- **THEN** the page shows that status and the time of the latest sample, if any, instead of a rate

#### Scenario: Page refresh
- **WHEN** the monitoring page is open
- **THEN** it refreshes its data every 30 seconds without reloading the page

### Requirement: RF-11 RF-29 Neighbours in the device detail
The device detail SHALL show a neighbours section, loaded from the neighbour endpoint, with one row per entry: protocol, local port (the interface name, or the reason it is not mapped), remote system name and description, remote chassis identifier with its subtype, remote port, decoded capabilities, advertised management addresses, and the match. A linked entry SHALL show a link to the matched device page, marked as inferred, with its methods and evidence available on demand; an unlinked entry SHALL show its candidacy result or the reason it was never a candidate. Stale and absent entries SHALL be marked, the provenance of every group SHALL be available on demand, and all text, subtypes, capability names, reasons and table outcomes SHALL come from the Spanish and English translation files.

#### Scenario: Linked neighbour
- **WHEN** the detail of `lab-sw-01` is shown
- **THEN** the `srx-01` neighbour shows a link to the `srx-01` device page marked as inferred, and on demand the methods chassis identifier and management address with their evidence

#### Scenario: Capabilities as readable text
- **WHEN** the neighbours of `lab-sw-01` are shown in Spanish or in English
- **THEN** each neighbour's capabilities appear as translated names, such as bridge, router, telephone, WLAN access point and station only, never as the hexadecimal value, which is available only on demand with the provenance

#### Scenario: Neighbour that did not answer
- **WHEN** the `lab-ph-01` neighbour is shown
- **THEN** it shows no link and the translated reason for `no_response`, with the run it comes from

#### Scenario: Neighbour without management address
- **WHEN** the `lab-cam-01` neighbour is shown
- **THEN** it shows that it was never a candidate because it advertises no management address

#### Scenario: Conflicting match
- **WHEN** an entry is returned with a conflict
- **THEN** no link is shown, and the section says the match is ambiguous and lists the candidate devices with links

#### Scenario: No neighbours
- **WHEN** the detail of `srx-01` is shown
- **THEN** the section says that no neighbours are stored and shows, per table, whether its latest query was empty, not supported, did not answer or never ran

#### Scenario: Both languages
- **WHEN** the language is switched between Spanish and English on the detail of `lab-sw-01`
- **THEN** every text of the neighbours section changes language, and the locale test fails if a new key is missing in either file

#### Scenario: Neighbours fail to load
- **WHEN** the neighbour request fails with an error other than 401
- **THEN** the rest of the device detail is still shown and the section shows a load error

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

### Requirement: RF-26 RF-27 Traffic analysis page
The web interface SHALL provide a traffic analysis page, reachable from the navigation, with a range selector and these views:
- interface usage per device and source, with a chart over time of the rates from flows beside the counter-sample rates;
- the top senders, receivers and protocols as ranked tables with proportional bars, per source;
- the deviations with their source, factor, mean and baseline;
- the receiver status, including NetFlow port assignments, drops per port and lost flows.

Every traffic value SHALL carry two marks: its source (sFlow or NetFlow) and whether it is observed or estimated; a value with observed and estimated parts SHALL be marked estimated and show its observed share. Its method, sample or flow count and sampling rates SHALL be available on demand, and counter-sample values SHALL be marked as observed. Every device SHALL show how it was attributed, and NetFlow attribution SHALL be marked inferred with its method. Provisional intervals SHALL be marked in the chart and in its table. The chart SHALL have a table with the same values as its alternative. All text SHALL come from the Spanish and English translation files, and the chart library SHALL be loaded by this page only.

#### Scenario: Estimated values marked
- **WHEN** the page shows the top senders of the lab
- **THEN** every value is marked as estimated, and its sample count and sampling rates are visible on demand

#### Scenario: Source and origin marked
- **WHEN** the page shows the interfaces of `lab-sw-01` and `srx-01`
- **THEN** `lab-sw-01`'s values are marked sFlow and estimated, `srx-01`'s counted values are marked NetFlow and observed, its mixed values NetFlow and estimated with their observed share, and `srx-01` shows its attribution as inferred, by port

#### Scenario: Interface chart
- **WHEN** an interface of `lab-sw-01` is chosen
- **THEN** a chart shows its estimated and counter-sample rates over the range, and a table lists the same points

#### Scenario: Provisional intervals
- **WHEN** an interface of `srx-01` is chosen and the latest intervals are provisional
- **THEN** the chart marks those intervals and the table labels them as provisional

#### Scenario: Deviation shown
- **WHEN** the range includes the generator's spike
- **THEN** the deviations view lists the spiking sender with its factor, mean and baseline intervals

#### Scenario: No data
- **WHEN** no device has sent sFlow or NetFlow in the range
- **THEN** the page says that no flow data was received, not that there was no traffic, and shows the receiver status

#### Scenario: NetFlow receiver status
- **WHEN** a port assignment does not resolve to a device
- **THEN** the receiver status shows that assignment as unknown with its port and its `unknown_exporter` drops

#### Scenario: Both languages
- **WHEN** the language is switched on the traffic page
- **THEN** every text, the marks and the units change language, and the locale test fails if a key is missing in either file

### Requirement: RF-14 RF-15 RF-29 End-hosts page
The web interface SHALL provide an end-hosts page with a search box for an IP or MAC address and a table of hosts with MAC address, IP addresses, VLANs, location, and first and last observation. Each location SHALL show a mark for **direct**, **probable** or **not located**, separate from the mark of its origin, **inferred**; IP addresses and forwarding entries SHALL show the mark **observed**. A host's detail SHALL show:
- the location's method and reason in words;
- its flags in words, including the unconfirmed devices and mixed runs;
- each confirmed sighting's switch, port, VLAN, entry, time and port role with its signals;
- the unconfirmed sightings apart, with their reason in words;
- the history. The search SHALL be exact only, and SHALL be kept in the page state, not in the URL. Every text SHALL be in Spanish and English.

#### Scenario: Direct location
- **WHEN** the administrator searches the IP address of a host learned on one access port
- **THEN** the row shows the switch and port, a "direct" mark and an "inferred" mark, and the IP address with an "observed" mark

#### Scenario: Probable location with two candidates
- **WHEN** the administrator opens the detail of a host learned on two access ports
- **THEN** both ports are listed as candidates with a "probable" mark and the reason in words, in the selected language

#### Scenario: Unconfirmed sighting
- **WHEN** the administrator opens the detail of a host whose sighting on one switch is unconfirmed because the switch did not answer
- **THEN** that sighting is shown apart from the location's candidates, with the reason in words in the selected language

#### Scenario: Search not in the address bar
- **WHEN** the administrator searches a MAC address
- **THEN** the page URL does not contain it

#### Scenario: Invalid search
- **WHEN** the administrator searches text that is neither an IP nor a MAC address
- **THEN** the page shows a translated message saying which formats are accepted, without sending the text again

#### Scenario: Host known only from ARP
- **WHEN** a host is known only from IP-MAC (ARP) tables
- **THEN** the row and the detail show "not located" with the reason in words, never a probable location or an empty field

#### Scenario: Nothing kept in the browser
- **WHEN** the administrator searches an address, opens a host's detail, leaves the page and comes back
- **THEN** neither the address nor the MAC address is in the URL, the history state, `localStorage` or `sessionStorage`, and the search box has autocomplete and spelling turned off

#### Scenario: Stale location
- **WHEN** a host's location is stale
- **THEN** the row shows the stale mark and the age

### Requirement: RF-22 Hosts per port in the device detail
The device detail SHALL show the hosts seen on each port and their number, with the port's role marked as inferred and its signals on demand, each host with its location kind, and the state of the bridge port, interface stack and forwarding tables, so that a switch without hosts can be told apart from one whose tables are not available, did not answer, were read only in part, failed or were skipped by a load limit. On an infrastructure or unknown port the hosts SHALL be presented as seen through the port, not as connected to it.

#### Scenario: Access port with hosts
- **WHEN** the administrator opens `lab-sw-01`'s detail
- **THEN** `ge-0/0/1` shows "access" with its two hosts and the count 2, and `ge-0/0/23` shows "infrastructure" with the reasons and its hosts as seen through the port

#### Scenario: Location not verified against the interface stack
- **WHEN** the administrator opens the detail of a device whose `ifStackTable` did not answer in full, or of a host seen on it
- **THEN** the device section says in words that its ports could not be checked against the interface stack, and the host detail says it for each such sighting, in the selected language

#### Scenario: Tables not available
- **WHEN** the administrator opens the detail of a device whose forwarding tables are not available
- **THEN** the hosts section says that the forwarding tables are not available on this device, in the selected language

#### Scenario: Switch without hosts
- **WHEN** the administrator opens `lab-sw-03`'s detail
- **THEN** the hosts section says that the forwarding tables answered in full with no learned entries

#### Scenario: Partial, failed or skipped query
- **WHEN** the latest forwarding-table query of a device was read only in part, failed or was skipped by a load limit
- **THEN** the hosts section says so with the category or the limit, and never as a switch without hosts

