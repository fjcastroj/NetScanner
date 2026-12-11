## ADDED Requirements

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
