# Proposal

## Why

Discovery already reads LLDP and CDP on every device it reaches and stores
each neighbour entry in `neighbor_entries`, but nothing shows them. An
administrator cannot see, from a device, what is connected to each port,
whether that neighbour is already in the inventory, or why it is not. For
the OE6 evaluation that last question matters most: when a device is missing
from the inventory, the neighbour that advertised it and the result of its
candidacy explain the gap.

This change only reads what is already stored. It sends no new SNMP query
and it does not build topology links: a neighbour entry stays an
observation of one device, as the topology iteration (RF-19) expects to find
it.

## What Changes

- A new API route returns the neighbours of one device. For each entry it
  gives the protocol, the local port (the mapped interface, or why the port
  could not be mapped), the remote chassis identifier and subtype, the remote
  port, the remote system name and description, the advertised capabilities
  (raw and decoded), the advertised management addresses, and their
  provenance: query, run, first and last seen, staleness and presence.
- The route also says, for LLDP and CDP, how the latest query of each
  neighbour table ended on that device. The interface can then tell "no
  neighbours" apart from "table not supported" and "device did not answer".
- **Match with the inventory**, computed when the data is read: a neighbour
  is linked to an inventoried device when its LLDP chassis identifier equals
  the chassis identifier stored for that device, or when one of its
  advertised management addresses is a known address of that device. A
  match is always returned as **inferred**, with the methods that support
  it and their evidence, because no standard guarantees that a chassis
  identifier or an address identifies one device. When the methods point to
  different devices, a conflict is reported and no link is made.
- **Candidacy result** when there is no link: for each advertised address,
  the latest discovery run that recorded it and its result (`no_response`,
  `auth_failed`, `out_of_scope`, `max_depth`, ...). When no run ever recorded
  it, the reason: no management address advertised, management addresses
  never retrieved, or addresses advertised but not recorded by any run.
- **Discovery stores two things it already reads but drops**, with no new
  query (a gap against the existing network-observations spec):
  - the IPv4 management address of each CDP cache entry, which today is
    used as a candidate but not stored;
  - the confirmed absence of LLDP management addresses, when a complete
    `lldpRemManAddrTable` query has no row for an entry. Today that entry
    looks the same as one whose addresses were never read.
- Web interface: a neighbours section in the device detail, in Spanish and
  English, with a link to the matched device, or the reason there is none.
  Provenance and match evidence are shown on demand, as in the rest of the
  detail.
- Lab: `lab-sw-01` (synthetic) gets three more LLDP neighbours: `srx-01`,
  using values derived from the `srx-01` capture, so that a link by chassis
  identifier can be tested; `lab-ph-01`, advertising the address where no
  agent answers; and `lab-cam-01`, which advertises no management address.
  `srx-01` and `lab-sw-02` are not modified.

## Requirements covered

- RF-05 [E] (extended): the LLDP and CDP data collected during discovery is
  readable, together with what each neighbour led to.
- RF-06 [E] (extended): the view tells apart a neighbour table that did not
  answer, was not supported, or was empty.
- RF-11 [E] (extended): the device detail includes its neighbours.
- RF-28, RF-29 [E] (extended): every neighbour value and every match carries
  its origin, method, sources or evidence, and age. RF-30 [D] (already
  implemented) applies: stale neighbours are marked, never hidden.
- RNF-08 [E]: CDP decoding (capabilities and addresses) stays in its own
  module.
- RNF-12 [D] (already implemented): every new text is in both translation
  files.
- RNF-01 to RNF-04 and RNF-10 [E] apply unchanged. RNF-02 and RNF-06 are
  not affected, because no query is added.

## Capabilities

### New Capabilities

- `device-neighbors`: how the neighbours of a device are read: local port,
  decoded capabilities, match with the inventory, candidacy result, and the
  state of the neighbour tables.

### Modified Capabilities

- `network-observations`: CDP management addresses are stored, and the
  absence of LLDP management addresses is recorded once a complete query
  confirms it.
- `inventory-api`: new route for the neighbours of a device, behind the
  session.
- `web-ui`: neighbours section in the device detail.
- `snmp-lab`: the three new LLDP neighbours of `lab-sw-01`, and corrected
  capabilities for `lab-ap-01`.

`device-discovery` does not change. In the end-to-end lab run, both new
lab addresses (10.99.0.13 and 10.99.0.9) are seeds, and the engine keeps
the first record of an address, so the run report stays the same.

## Out of Scope

- Topology map and topology links (RF-19 to RF-21, iteration 3). A match
  links a neighbour entry to a device. It does not create a link between
  two devices, and it is not stored.
- Any new SNMP query, or a change to the order or set of tables read by
  discovery.
- IP-MAC entries in the device detail (RF-12), FDB and host location.
- Alerts of any kind, including "new neighbour" (RF-18).
- Matching a CDP device identifier against device names. Names are not
  identities, and no rule can say when they coincide.
- CDP in the lab. No lab device is a Cisco-like device, and adding CDP to a
  Juniper-like or Fortinet-like synthetic switch would model vendor behaviour
  nobody verified. CDP is tested with the scripted agent and store fixtures.

## Impact

- Migration `0007`: the column `neighbor_entries.remote_sys_desc`, so that
  the remote system description that discovery already walks
  (`lldpRemSysDesc`) is stored. This was added during implementation,
  because the description was walked but not stored (design D12). The CDP
  management addresses use the existing `man_addr` group of
  `neighbor_entries`.
- Backend: a new reading module for neighbours, the matching and candidacy
  rules, capability decoding per protocol (LLDP in the generic mapping, CDP
  in `discovery/cdp.py`), small changes in `store_neighbors`,
  `store_neighbor_man_addresses` and the discovery engine, and the route
  `GET /api/devices/{device_id}/neighbors`.
- Frontend: neighbours section in `DevicePage`, types in `api.ts`, and keys
  in `es.json` and `en.json`.
- Lab: the generator, `lab-sw-01.snmprec`, the manifest and the lab README.
  The end-to-end run report is unchanged. The stack test also reads the
  neighbours of `lab-sw-01`.
- Security: the route is read-only and behind the session. Neighbour data is
  sensitive inventory data and is never logged. No credential is involved.
