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

