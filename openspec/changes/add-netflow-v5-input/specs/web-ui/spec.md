## MODIFIED Requirements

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
