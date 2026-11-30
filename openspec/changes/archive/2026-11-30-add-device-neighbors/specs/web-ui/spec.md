## ADDED Requirements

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
