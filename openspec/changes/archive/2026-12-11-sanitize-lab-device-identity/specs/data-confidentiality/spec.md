## ADDED Requirements

### Requirement: Device model and software release kept out of the repository
The check SHALL reject, in every file it scans, any value that identifies the model or software of a real device:
- a Juniper or Fortinet product family immediately followed by a model number;
- a model in the captured Juniper `sysDescr` format other than the synthetic `lab00`;
- a Junos-style release other than the synthetic `0.0R0.0`;
- an image build-date field;
- vendor copyright years;
- an object identifier in the Juniper product branch or the Fortinet model branches.

The synthetic values SHALL be the only exceptions, built into the rule rather than the allowlist. Each finding SHALL report the file, the line and the rule, never the matched value. The rule's own tests SHALL build forbidden values at run time.

#### Scenario: Model of a known family
- **WHEN** a staged file contains a Juniper or Fortinet family name immediately followed by a model number, in any case
- **THEN** the check fails and reports the file, line and rule without printing the value

#### Scenario: Software release
- **WHEN** a file contains a Junos-style release or `JUNOS` followed by a version other than `0.0R0.0`
- **THEN** the check fails without printing the value

#### Scenario: Synthetic values
- **WHEN** a file contains `Juniper Networks, Inc. lab00 internet router, kernel JUNOS 0.0R0.0,` or the generic object identifiers of the lab
- **THEN** the device identity rule reports nothing

#### Scenario: Build-date field, copyright years and product identifiers
- **WHEN** a file contains an image build-date field, vendor copyright years, or an object identifier with further arcs below the Juniper product branch or a Fortinet model branch
- **THEN** the check fails without printing the value

#### Scenario: Interface names and ordinary versions
- **WHEN** a file contains interface names such as `ge-0/0/0` or `ae0`, MIB object identifiers, or version strings such as `7.2.5`
- **THEN** the device identity rule reports nothing

#### Scenario: Whole repository
- **WHEN** the check runs with `--all`
- **THEN** the device identity rule finds nothing, including in the documentation and in archived changes
