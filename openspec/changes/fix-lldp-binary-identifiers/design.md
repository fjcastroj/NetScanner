# Design

## Context

`discovery/mapping.py` turns SNMP values into store rows.
- `text()` decodes every octet string meant as text with
  `bytes.decode("utf-8", errors="replace")`.
- `lldp_id()` formats LLDP chassis and port identifiers. It handles only
  the MAC subtype (chassis 4, port 3, six octets) and sends every other
  subtype to `text()`.

With subtype networkAddress (chassis 5, port 4), LLDP-MIB defines the
identifier as one octet holding an IANA address family number, followed by
the address. IP phones on a real network use it for their chassis id. The
family octet `0x01` and most IPv4 octets are not printable, and many are
not valid UTF-8 in sequence. The stored value then contains U+FFFD in place
of the octets it could not decode. U+FFFD erases which octet was there, so
the original value cannot be rebuilt from what is stored.

Facts from the code that shape this design:

| Fact | Consequence |
|------|-------------|
| `text()` is used for LLDP and CDP identifiers and names, `sysName`, `sysDescr`, `ifDescr`, `ifName`, `ifAlias` and the ENTITY-MIB model and version | The fix goes in `text()` itself, so every caller gets it (D2) |
| `lldp_chassis()` uses `lldp_id()` for the device's own `lldpLocChassisId`, which identity resolution compares with stored chassis ids | A device whose chassis id was stored with U+FFFD would not be recognised by its correct value, and would become a second device with an identity conflict (D4) |
| Identity resolution treats a device known by its address but without a chassis id as "unlabelled", and gives it the reported chassis id | A corrupted chassis id can be treated as "not reported" with a one-line rule, with no data migration (D4) |
| The neighbour view matches entries by chassis id and by advertised management address | A decoded network-address chassis id is an address that can be compared with stored addresses (D5) |
| `vendors/juniper.py` reads fragments of the stored `sysDescr` | It keeps working: printable `sysDescr` values do not change |
| PostgreSQL refuses the NUL character in text columns, and `errors="replace"` keeps a 0x00 octet as NUL. The resulting database error is a `SQLAlchemyError`, which the discovery engine treats as fatal (found while writing the D4 test) | With the old rule, an identifier with a zero octet, such as the IPv4 10.99.0.9 (`01 0a 63 00 09`), did not store a corrupted value: it failed the whole discovery run. The hexadecimal fallback of D2 removes that failure too. Corrupted values stored earlier are the ones without a zero octet |

## Goals / Non-Goals

**Goals:** never store a value that hides lost octets; decode network-address
identifiers as addresses; keep the device identity stable across the fix;
use the decoded address in the neighbour match.

**Non-Goals:** repairing values already stored, adding discovery candidates
or queries, interpreting other LLDP subtypes, changing the API shape.

## Decisions

### D1. Identifier decoding by subtype — Decision
`lldp_id(subtype, value, kind)`:
| Subtype | Rule | Otherwise |
|---|---|---|
| networkAddress (chassis 5, port 4) | first octet 1 and 4 more octets: IPv4 (`ipaddress.IPv4Address`); first octet 2 and 16 more octets: IPv6, in its compressed form | colon-separated hexadecimal of the whole value |
| macAddress (chassis 4, port 3) | 6 octets: colon notation, as today | colon-separated hexadecimal |
| any other | the text rule (D2) | — |

The family numbers are the IANA "Address Family Numbers" registry that
LLDP-MIB's `LldpChassisId` and `LldpPortId` conventions refer to (via
`AddressFamilyNumbers` of IANA-ADDRESS-FAMILY-NUMBERS-MIB). Only 1 and 2 are
decoded. Other families, such as the family 6 that 802.1AB lists for 802 MAC
addresses, become hexadecimal: no rule is assumed for them. The decoding
is fixed by the MIB, so the value stays observed (data-provenance
"Observed data").

A value that is not `bytes` is passed through unchanged, as today, because
the client already decodes some types. A `str` value goes through the text
rule too, so that a replacement character can never come from upstream.

Alternatives:
- Store the raw octets in a binary column (discarded: it needs a migration,
  and every identifier would need two columns).
- Prefix the value with the family name, for example `ipv4:10.99.0.9`
  (discarded: the subtype already says it is an address, and the plain
  address can be compared with stored addresses directly).

### D2. One text rule for every octet string — Decision
`text(value)`:
1. Drop trailing NUL octets. Some agents pad DisplayString values with them,
   and a NUL is never part of a DisplayString (SNMPv2-TC).
2. Decode as strict UTF-8. If decoding fails, return colon-separated
   hexadecimal of the original octets, NULs included.
3. If any character is not printable (`str.isprintable()`), except tab,
   carriage return and line feed, return the hexadecimal form. This also
   catches U+FFFD sent as valid UTF-8 by an agent.

So the value is either faithful text or a reversible hexadecimal form.
There is no third case. Hexadecimal is lowercase, two digits per octet,
separated by colons. That is the notation already used for MAC
identifiers, so the interface shows a familiar form, and the dump shows
which values are binary.

Hexadecimal text can be confused with a real text value made of hex digits
and colons. The subtype and the field say which one was meant. No consumer
compares free text with a MAC identifier, and the chassis rule compares
subtype and value together.

Alternatives: Latin-1 as a fallback (discarded: it turns any octet into some
character, so binary data would look like text and nothing would tell them
apart); `errors="backslashreplace"` (discarded: reversible, but a third
notation that nothing else uses).

### D3. CDP uses the same rule — Decision
`cdp.py` imports `text` from `mapping`, so `cdpCacheDeviceId` and
`cdpCacheDevicePort` follow D2 with no change in `cdp.py`.
`cdpCacheCapabilities` is already hexadecimal (`hexstr`), and the
management address already requires a four-octet IPv4 value.

### D4. Identity of devices whose chassis id was stored by the old rule — Decision
`store/identity.resolve_device` treats a device known at the queried
address as unlabelled when its stored chassis id is `None`. The rule adds:
"…or contains U+FFFD". With the new decoding, no new value contains it
(D2), so only values stored before this change match. The device is then
matched by its address (method `address`, plus the `chassis-id` resolution
of the new value), and its chassis group is updated with the correct value
from the same query. Without this rule, the correct chassis id would not
match the stored one. A second device would be created, and an
address-identity conflict recorded against the first.

Alternatives:
- A data migration that sets corrupted chassis ids to "not retrieved"
  (discarded: it rewrites stored observations, and the code rule gives the
  same result at the moment the correct value is read).
- Leave it (discarded: duplicates on the real network, which is where the
  defect was seen).

The old `chassis-id` resolution row, with the corrupted key, stays as a
historical resolution of the same device. It can never match again,
because no new key contains U+FFFD.

### D5. Network-address chassis id in the neighbour match — Decision
New inferred method `neighbor-chassis-address`, version 1, in the registry
and in `docs/provenance.md`. It applies to an LLDP entry whose
`remote_chassis_id_subtype` is 5 and whose stored `remote_chassis_id`
parses as an IP address, which D1 guarantees only for families 1 and 2. That
address is compared with `device_addresses`, as the management-address
method does. Its evidence names the neighbour entry with the chassis
subtype and value, and the address record with its source and last seen
time.

A separate method, not an extension of `neighbor-management-address`,
because the assumption is different. A management address is advertised as
"the address to manage me". A chassis id that happens to be an address is
an identifier, and nothing guarantees that the device answers on it.
Keeping the methods apart lets the evidence and the interface say which one
supported the match. Several methods agreeing on one device give one link.
Disagreeing ones give a conflict, as before.

Not added to candidacy: discovery does not use the chassis address as a
candidate (no new query or candidate, out of scope). The candidacy result
stays about the advertised management addresses only.

**Hypothesis N3:** IP phones and other devices that advertise a
network-address chassis id answer SNMP on that address, or at least have it
among their addresses. To verify in OE6: for neighbours linked by
`neighbor-chassis-address`, compare with the device's address table, and
record the model and firmware.

### D6. Values already stored with replacement characters — Decision
They cannot be recovered. U+FFFD replaced one or more octets without
recording which, and the original response is not stored (data
minimisation keeps only decoded values). They are corrected by the next
discovery that reads the same row again: neighbour entries, system group
and interfaces are keyed by device and index, and the new value replaces the
old one through the normal provenance rules. The device chassis id follows
D4. Until then, the old value is shown as it is, with its age and staleness.
No migration rewrites it.

### D7. Lab: lab-ph-01 with a network-address chassis id — Decision
The generator writes `lab-ph-01`'s `lldpRemChassisIdSubtype` as 5 and its
`lldpRemChassisId` as `01 0a 63 00 09`: IPv4 10.99.0.9, the silent address
it already advertises as management address. That is how phones commonly
identify themselves. The value is invented, and the manifest says so.
`srx-01` is not modified, and its byte-identity test still holds. Through
the lab, the end-to-end test reads the chassis id as `10.99.0.9` with
subtype networkAddress. `neighbor-chassis-address` finds no device there,
because nothing answers on 10.99.0.9, so the linking case is tested with
store fixtures.

## Data model and security impact

- No migration. Every column keeps its type and length. The hexadecimal
  form of n octets takes 3n − 1 characters. Within the 255 characters of
  identifiers and names, that is at most 85 binary octets, and within the
  1024 characters of descriptions, at most 341. A longer binary value is
  rejected by the store's length validation, which counts the row as
  rejected without storing its value. That is the existing behaviour for
  oversized values (see Risks). The longest decoded address is an IPv6
  address (39 characters).
- No new route, query or secret. Hexadecimal output is a notation, not an
  interpretation. It adds no information beyond what the device sent.

## Risks / Trade-offs

- [A text value that changes notation: a device that sent, for example, a
  Latin-1 `sysDescr` now shows hexadecimal instead of text with replacement
  characters] → nothing that a reader could trust is lost, and the
  hexadecimal can be decoded by hand if needed.
- [A binary value too long for its column in hexadecimal: more than 85
  octets for an identifier or name, more than 341 for a description, such
  as a long `sysDescr` in a non-UTF-8 encoding] → the row is rejected and
  counted, as any oversized value, and the rejection is visible in the
  query record. Before this change, such a value was stored with
  replacement characters, so nothing reliable is lost, but the rest of the
  row is not stored either. LLDP identifiers that long, and non-UTF-8
  descriptions, have not been seen in the lab or the capture. If the
  evaluation shows them, a later change can widen the column or keep a
  bounded prefix with its own method.
- [Trailing NULs are dropped from text values] → only at the end, and only
  when they are padding of an otherwise valid value. A value that is NULs
  only becomes the empty string.
- [D4 assumes that any stored U+FFFD comes from the old rule] → no other
  code stored text with replacement characters (`errors="replace"` appears
  only in `mapping.text`), and an agent sending U+FFFD as valid UTF-8 is now
  stored as hexadecimal (D2).

## Open Questions

None.
