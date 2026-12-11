## MODIFIED Requirements

### Requirement: Vendor name inferred from the enterprise number
The system SHALL store the vendor name derived from the enterprise number as inferred, with the registry method, because the enterprise number identifies the organisation that owns the agent's object identifier, not necessarily the manufacturer of the hardware.

#### Scenario: Known enterprise number
- **WHEN** the enterprise number is in the vendor registry
- **THEN** the vendor name is stored as inferred with the method `enterprise-registry` and the enterprise number as evidence

#### Scenario: Object identifier outside the product branch
- **WHEN** a device's `sysObjectID` is in a known enterprise but outside its product branch, such as `srx-01`'s `1.3.6.1.4.1.2636.99999.1`
- **THEN** the vendor name (Juniper) is stored as inferred with the method `enterprise-registry`, exactly as for a product object identifier, because only the enterprise number is read

#### Scenario: Generic agent
- **WHEN** the enterprise number belongs to a generic SNMP agent such as Net-SNMP
- **THEN** no hardware vendor is inferred and the vendor is stored as unknown together with the enterprise number

#### Scenario: Unknown enterprise number
- **WHEN** the enterprise number is not in the registry
- **THEN** the vendor is stored as unknown together with the enterprise number, not guessed

### Requirement: RF-11 RNF-08 Juniper model from the captured sysDescr format
The system SHALL infer a Juniper device's model and software version from `sysDescr` with a vendor rule in its own module only when the `sysObjectID` is in the Juniper enterprise (2636), ENTITY-MIB gave no model and the generic `model`/`version` pattern found nothing. The rule SHALL match only the format observed in the `srx-01` capture (`<model> internet router, kernel JUNOS <version>`), SHALL store model and version as inferred with its own method name and only the matched fragments as evidence, never the whole `sysDescr`, and SHALL infer nothing for any other format. No such rule SHALL exist for a vendor without a verified capture.

#### Scenario: srx-01
- **WHEN** `srx-01`, whose `sysDescr` has no `model` keyword and which has no ENTITY-MIB, is discovered
- **THEN** its synthetic model `lab00` and version `0.0R0.0` are stored as inferred with the method `juniper-sysdescr-pattern`, and the evidence holds the two matched fragments only

#### Scenario: Juniper sysDescr in another format
- **WHEN** a device in the Juniper enterprise has a `sysDescr` in another format, such as `lab-sw-01`'s synthetic one
- **THEN** no model is inferred

#### Scenario: Captured format under another enterprise
- **WHEN** a device whose `sysObjectID` is outside the Juniper enterprise has a `sysDescr` in the captured format
- **THEN** no model is inferred

#### Scenario: Generic pattern first
- **WHEN** a Juniper `sysDescr` contains a `model <x>` fragment
- **THEN** the generic method `sysdescr-model-pattern` is used and the Juniper rule is not applied
