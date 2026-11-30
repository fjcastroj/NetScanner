# Proposal

## Why

Iteration 3 (OE4) asks for a topology: links from LLDP and CDP, one-sided
ones included (RF-19 [E]), and an interactive map that tells observed data
from inferred data (RF-21 [E]). Everything needed is already stored:
- the inventory;
- the LLDP and CDP neighbour entries with their provenance;
- since `add-device-neighbors` and `fix-lldp-binary-identifiers`, an
  inferred match of each entry with an inventoried device, with its method
  and evidence.

What is missing is putting the entries of every device together into nodes
and links, and showing them as a map. The OE6 evaluation also needs this
view, to measure topology accuracy against the reference inventory.

## What Changes

- **Topology computed when reading.** It is built from stored data only,
  with no SNMP query and nothing stored. Nodes and links carry their
  provenance.
  - **Nodes.** Managed devices of the inventory. Unmanaged neighbours,
    identified by their chassis id when they have one. A neighbour reported
    by several devices is one node when its identification allows it.
  - **Links.** One per adjacency between a local interface and a remote
    port. A link is **confirmed** when both ends report each other with
    coherent ports, and **seen from one side** when only one end reports
    it. The identity of the remote end is inferred, with the method and
    evidence of the neighbour view. An entry whose match is a conflict ends
    on an "ambiguous" node and is never linked to a managed device.
  - **Stale.** Nodes and links supported only by stale entries are marked
    stale.
  - **Groups.** Unmanaged neighbours of the same kind, hanging from the same
    single device, form a group (for example the phones of an access
    switch). Groups are collapsed by default and can be expanded.
- **API.** `GET /api/topology` sits behind the session, and the route
  enumeration test covers it. It has a configurable ceiling on the number
  of elements (`NETSCANNER_TOPOLOGY_MAX_ELEMENTS`).
- **Web.** A topology page in Spanish and English:
  - automatic layout and a legend of node and link types;
  - a detail panel for the selected node or link, with a link to the device
    detail for managed devices;
  - a filter for stale elements, and collapsing and expanding of groups;
  - keyboard access for the essentials, and a table view as an alternative
    to the map.
- **Library decision closed.** The map library is Cytoscape.js 3.35.0 (MIT),
  pinned exactly, with no layout extension. `openspec/config.yaml` records
  the decision.
- **Lab.** A third synthetic switch, `lab-sw-03` (10.99.0.4), with LLDP and
  a mutual link with `lab-sw-01` (the confirmed link). It also reports
  `lab-ap-01`, which `lab-sw-01` already sees (a neighbour reported by two
  devices), and four phones (a group). The stale case comes from a second
  run that excludes `lab-sw-03`. `srx-01` is not modified.

## Requirements covered

- RF-19 [E]: links from LLDP and CDP, one-sided ones included.
- RF-21 [E]: interactive map that tells confirmed links from one-sided
  ones, and marks inferred identities.
- RF-28, RF-29 [E] (extended): every node and link carries its origin,
  methods, sources and age.
- RF-30 [D] (already implemented, applied): stale nodes and links are
  marked and can be hidden, never deleted.
- RNF-12 [D] (already implemented): every new text in both translation
  files.
- RNF-07 [E]: the map library only consumes the API's plain nodes and
  links.
- RNF-01 to RNF-04 and RNF-10 [E] apply unchanged. RNF-02, RNF-03 and RNF-06
  are not affected, because no query is added.

## Capabilities

### New Capabilities

- `topology-view`: how nodes, links, their classification, identity,
  staleness and groups are computed from the stored neighbour data.

### Modified Capabilities

- `inventory-api`: the topology route. The scenarios of the device list and
  of the neighbours of `lab-sw-01` change with the new lab switch (four
  devices, six neighbours).
- `web-ui`: the topology page.
- `snmp-lab`: `lab-sw-03` and its neighbours.
- `device-discovery`: the end-to-end lab run also discovers `lab-sw-03`
  through LLDP.
- `device-neighbors`: `lab-sw-01` has six neighbours.

## Out of Scope

- Links inferred from FDB, ARP or IP-MAC tables without LLDP or CDP (RF-20,
  later in iteration 3).
- Saved node positions, editing the map, and alerts of any kind.
- New SNMP queries or discovery candidates.
- End hosts per access port (RF-22 [D]). Groups only fold neighbours that
  LLDP or CDP report.
- Merging an LLDP and a CDP report of the same neighbour into one node:
  their identifiers are not comparable (design D2).

## Impact

- Backend:
  - a new package `netscanner.topology`, which reuses the neighbour match of
    `netscanner.neighbors`, reading every device in one snapshot;
  - the route `GET /api/topology` and the setting
    `NETSCANNER_TOPOLOGY_MAX_ELEMENTS` (in `.env.example`);
  - two inferred methods in the registry: `topology-same-chassis` and
    `topology-mutual-adjacency`.
  - No migration.
- Frontend:
  - the dependency `cytoscape@3.35.0`, pinned exactly and loaded only by the
    topology page, in its own chunk;
  - the topology page with its legend, panel, filter, groups and table;
    navigation; and keys in `es.json` and `en.json`.
- Lab:
  - a new agent `lab-sw-03` in the generator, the snmpsim data,
    `docker-compose.lab.yml`, the manifest and the README;
  - `lab-sw-01` gets one more neighbour;
  - the end-to-end expectations change: four devices, six candidates, and
    the same count per reason;
  - the stack test lists four devices and reads the topology.
- Security: the route is read-only and behind the session. Topology data is
  sensitive inventory data: it is never logged and appears only in that
  authenticated response. The new frontend dependency has no dependencies of
  its own, and the build and CI check it like the others.
