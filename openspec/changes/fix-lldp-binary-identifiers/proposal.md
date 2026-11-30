# Proposal

## Why

LLDP identifiers are not always text. With subtype networkAddress (chassis
id subtype 5, port id subtype 4), the value is one octet with the IANA
address family (1 IPv4, 2 IPv6) followed by the address. IP phones on a
real network advertise their chassis this way. `mapping.lldp_id` handles
only the MAC subtype and passes everything else to `text()`, which decodes
UTF-8 with `errors="replace"`. Those identifiers are stored with U+FFFD
replacement characters, and the original octets are lost. Any other octet
string decoded by `text()` (`sysDescr`, `ifAlias`, LLDP names and
descriptions, CDP device identifiers and ports) has the same problem when an
agent sends bytes that are not valid UTF-8.

This breaks RF-28. A stored value that is not what the device reported,
and cannot be traced back to it, is neither observed nor inferred: it is
wrong. It also hides addresses that the neighbour view could use to match a
neighbour with the inventory (RF-05, RF-11).

## What Changes

- **LLDP identifiers by subtype.**
  - networkAddress (chassis 5, port 4): an IPv4 or IPv6 address, according
    to the first octet and with the length that family requires. Any other
    family or length becomes hexadecimal.
  - macAddress (chassis 4, port 3): colon notation, as today. With a
    length other than 6 octets, hexadecimal.
  - Every other subtype follows the text rule below.
- **Text rule for every octet string decoded as text** (LLDP, CDP, system
  group, interfaces, ENTITY-MIB): valid UTF-8 whose characters are all
  printable, with tab, carriage return and line feed allowed, is stored as
  text. Anything else is stored as lowercase hexadecimal octets separated by
  colons. Trailing NUL octets, which some agents use as padding, are
  dropped first. No stored value ever contains U+FFFD.
- **Device identity after the fix.** A device whose stored chassis id
  contains U+FFFD was decoded by the old rule. The next time it reports its
  chassis, it is matched by its known address and the chassis id is
  replaced by the correct value, instead of creating a second device and an
  identity conflict.
- **Neighbour view.** A neighbour whose chassis id has subtype
  networkAddress and decodes to an address is also matched against the
  stored addresses of the inventory, with a new inferred method,
  `neighbor-chassis-address`.
- **Lab.** The synthetic neighbour `lab-ph-01` of `lab-sw-01` gets a chassis
  id of subtype networkAddress (IPv4 10.99.0.9, the silent address it
  already advertises). `srx-01` is not modified.
- Entries already stored with replacement characters cannot be recovered.
  They are corrected by the next discovery that reads them again.

## Requirements covered

- RF-28 [E] (fix): values are stored as the device reported them, or in a
  reversible notation (hexadecimal), never with characters that replace
  lost octets.
- RNF-04 [E] (fix): malformed or binary values in SNMP responses are decoded
  safely.
- RF-05, RF-11 [E] (extended): the neighbour view also matches a neighbour
  by its network-address chassis id.
- RF-29 [E] applies unchanged: the new method has its name, version and
  evidence.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `network-observations`: the decoding of identifiers and text values, and
  identity resolution after a chassis id stored by the old rule.
- `device-neighbors`: the third match method.
- `snmp-lab`: `lab-ph-01`'s network-address chassis id.

## Out of Scope

- Repairing stored values. The lost octets cannot be recovered from a
  replacement character, so the next discovery overwrites them.
- Using a network-address chassis id as a discovery candidate. No candidate
  or query is added. The address is used only to match a neighbour with the
  inventory when reading.
- Any other LLDP subtype decoding, such as interpreting chassisComponent or
  local values. They follow the text rule.
- Topology, IP-MAC and alerts.

## Impact

- Backend:
  - `discovery/mapping.py`: `text`, `lldp_id` and a hexadecimal helper;
  - `discovery/cdp.py` uses the same text rule;
  - `store/identity.py`: chassis ids stored by the old rule;
  - `neighbors/view.py` and the registry: the new method.
- No migration and no API shape change. The new method appears in the
  existing `match.devices[].methods` list. The web shows its translated
  name.
- Lab: the generator, `lab-sw-01.snmprec`, the manifest and the lab README.
  The stack test checks `lab-ph-01`'s chassis.
- Security: no new route, query or secret. Hexadecimal output keeps binary
  values reversible, without interpreting them.
