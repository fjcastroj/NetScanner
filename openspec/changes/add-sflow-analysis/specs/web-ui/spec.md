## ADDED Requirements

### Requirement: RF-26 RF-27 Traffic analysis page
The web interface SHALL provide a traffic analysis page, reachable from the navigation, with a range selector and these views:
- interface usage per device, with a chart over time of the estimated rates beside the counter-sample rates;
- the top senders, receivers and protocols as ranked tables with proportional bars;
- the deviations with their factor, mean and baseline;
- the receiver status.

Every value estimated from samples SHALL carry an "estimated" mark, with its method, sample count and sampling rates on demand, and counter-sample values SHALL be marked as observed. The chart SHALL have a table with the same values as its alternative. All text SHALL come from the Spanish and English translation files, and the chart library SHALL be loaded by this page only.

#### Scenario: Estimated values marked
- **WHEN** the page shows the top senders of the lab
- **THEN** every value is marked as estimated, and its sample count and sampling rates are visible on demand

#### Scenario: Interface chart
- **WHEN** an interface of `lab-sw-01` is chosen
- **THEN** a chart shows its estimated and counter-sample rates over the range, and a table lists the same points

#### Scenario: Deviation shown
- **WHEN** the range includes the generator's spike
- **THEN** the deviations view lists the spiking sender with its factor, mean and baseline intervals

#### Scenario: No data
- **WHEN** no agent has sent sFlow in the range
- **THEN** the page says that no sFlow data was received, not that there was no traffic, and shows the receiver status

#### Scenario: Both languages
- **WHEN** the language is switched on the traffic page
- **THEN** every text, the marks and the units change language, and the locale test fails if a key is missing in either file
