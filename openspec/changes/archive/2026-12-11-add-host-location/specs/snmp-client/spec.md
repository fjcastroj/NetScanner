## ADDED Requirements

### Requirement: RNF-06 Row limit per walk
A table walk SHALL accept a row limit of its own, and the client SHALL stop that walk at the lower of that limit and the global maximum number of rows per walk, with the same outcome and category as the global limit.

#### Scenario: Walk limit below the global limit
- **WHEN** a walk is given a row limit of 100 and the table has 150 rows, with the global limit at 200 000
- **THEN** the walk stops after 100 rows with outcome `partial` and category `row_limit`

#### Scenario: Walk limit above the global limit
- **WHEN** a walk is given a row limit above the global limit
- **THEN** the global limit applies

#### Scenario: Silent agent with a walk limit
- **WHEN** a walk with its own row limit is sent to an agent that does not answer
- **THEN** the walk ends as `no_response`, as without a limit

#### Scenario: Table not available with a walk limit
- **WHEN** a walk with its own row limit is sent for a table the agent does not implement
- **THEN** the walk ends as `not_available`, as without a limit
