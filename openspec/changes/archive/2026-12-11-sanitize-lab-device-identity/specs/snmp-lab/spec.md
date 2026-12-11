## MODIFIED Requirements

### Requirement: Origin of every lab device and value
Every lab device SHALL be listed in a manifest with its origin: real and anonymised, synthetic, or synthetic with values derived from a real device, in which case the manifest names which values (for example MAC addresses or IP addresses) and from which device. Real devices also record their vendor, the capture date and the anonymisation applied, without any real address, name or identifier. A real device SHALL be identified only by its vendor: its model and firmware are recorded as the synthetic values that replaced them, and the anonymisation note says so.

#### Scenario: Real device in the lab
- **WHEN** the manifest is read
- **THEN** `srx-01` appears as a real and anonymised Juniper firewall captured on 2026-11-03, with the synthetic model `lab00` and firmware `JUNOS 0.0R0.0`, and the anonymisation note says that model, firmware, the build-date field, copyright years and the product object identifier were replaced

#### Scenario: Synthetic device in the lab
- **WHEN** a synthetic switch is listed
- **THEN** it is marked as synthetic and the README explains which behaviours it models and which hypotheses it does not prove

#### Scenario: Synthetic device with derived values
- **WHEN** a synthetic switch uses MAC addresses taken from `srx-01`'s IP-MAC table
- **THEN** the manifest marks those values as derived from `srx-01`, so a reader can tell real, derived and invented data apart

### Requirement: Real data scoped to the captured device
Behaviour observed in real lab data SHALL be recorded as an observation of that captured device on that capture date, never as general behaviour of the vendor, and missing data SHALL be recorded as what was observed, not as lack of support, unless the column probe answered `noSuchObject`.

#### Scenario: Unimplemented MIB
- **WHEN** `srx-01` answers `noSuchObject` for ENTITY-MIB
- **THEN** the vendor note says that ENTITY-MIB was not implemented on that captured Juniper firewall on that date, not that Juniper devices lack it

#### Scenario: Supported table without data
- **WHEN** `srx-01` has no LLDP neighbours and the probe of `lldpRemTable` answers `noSuchInstance`
- **THEN** the note says that the LLDP remote table is supported and was empty in that capture, not that LLDP is unsupported

## ADDED Requirements

### Requirement: Device identity limited to the vendor in lab data
Lab data SHALL NOT contain the model, family with model number, software release, image build-date field, vendor copyright years or product object identifier of any real device. The real capture SHALL use the synthetic description `Juniper Networks, Inc. lab00 internet router, kernel JUNOS 0.0R0.0, anonymised lab capture (NetScanner lab)` in `sysDescr` and `lldpLocSysDesc`, in the format the Juniper model rule matches, and the `sysObjectID` `1.3.6.1.4.1.2636.99999.1`. Synthetic switches SHALL use the generic models `lab01` (Juniper enterprise, `1.3.6.1.4.1.2636.99999.2`) and `lab02` (Fortinet enterprise, `1.3.6.1.4.1.12356.99999.1`). Every object identifier SHALL stay in its vendor's enterprise and outside its product branches.

#### Scenario: Real capture
- **WHEN** `lab/snmpsim/data/srx-01.snmprec` is read
- **THEN** its `sysDescr` and `lldpLocSysDesc` are the synthetic description, its `sysObjectID` is `1.3.6.1.4.1.2636.99999.1`, and every other line is unchanged from the anonymised capture

#### Scenario: Synthetic switches
- **WHEN** the generator writes `lab-sw-01`, `lab-sw-02` and `lab-sw-03`
- **THEN** their descriptions name `lab01` or `lab02` and say they are synthetic, and their object identifiers are the generic ones of their vendor's enterprise

#### Scenario: Derived neighbour description
- **WHEN** `lab-sw-01` advertises `srx-01` as an LLDP neighbour
- **THEN** the remote description is the synthetic description read from the capture

#### Scenario: Behaviour kept
- **WHEN** the lab is discovered
- **THEN** `srx-01`'s vendor is inferred as Juniper and `lab-sw-02`'s as Fortinet from the enterprise number, and the Juniper rule infers model `lab00` and version `0.0R0.0` for `srx-01` only

#### Scenario: Anonymisation run again
- **WHEN** the identity step `lab/sanitize_identity.py` runs on an anonymised capture of a Juniper device whose `sysDescr`, `lldpLocSysDesc` and `sysObjectID` hold a model, a release, a build-date field and a product object identifier
- **THEN** the output holds exactly the synthetic description and `1.3.6.1.4.1.2636.99999.1`, every other line is unchanged, running it on its own output or on the committed `srx-01.snmprec` changes nothing, and a capture of any other enterprise is rejected without printing its values
