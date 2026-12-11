# Design

## Context

Since `add-device-neighbors` and `fix-lldp-binary-identifiers`,
`netscanner.neighbors` reads the stored LLDP and CDP entries of one device.
For each entry it returns its local port, its decoded capabilities, and an
inferred match with the inventory (`neighbor-chassis-id`,
`neighbor-management-address`, `neighbor-chassis-address`): linked,
conflict or none. A topology is the same data for every device at once, put
together into nodes and links.

Facts from the code and the lab that shape this design:

| Fact | Consequence |
|------|-------------|
| `read_device_neighbors` works on one device and does its lookups per call | The topology needs the same match for all devices in one snapshot, with batched lookups, not one call per device (D1) |
| Each LLDP entry stores the local port id and subtype that the device advertises for that port (`local_map.local_port_id`), and the remote port id and subtype it received | Two reports can be checked against each other port by port, without new data (D3) |
| `lab-sw-02` has no LLDP-MIB by design, `srx-01` reports no neighbours, and the real capture is never modified | No pair of lab devices reports each other today, so a confirmed link needs a third synthetic switch (D9) |
| `srx-01` is a Juniper firewall chassis cluster (lab README, H3) | Two devices may share a chassis id. The neighbour view then returns a conflict, and the topology must not hide it (D2) |
| The frontend has no graph library, and `openspec/config.yaml` left the choice open | This change takes the decision (D7) |
| Staleness is computed when reading, against `NETSCANNER_STALE_AFTER`, and the lab data is static | A stale case in the lab needs a second run that no longer reads some device, plus a short staleness period in the test (D4, D9) |

## Goals / Non-Goals

**Goals:** a topology of nodes and links computed when reading, where every
identity and every confirmation is labelled as inferred with its method and
evidence; a usable, accessible map with a table alternative; a lab that
shows each case.

**Non-Goals:** FDB-, ARP- or IP-MAC-based links (RF-20), stored positions,
map editing, alerts, new queries, end hosts per access port (RF-22).

## Decisions

### D1. A package that reads every device at once — Decision
New package `netscanner.topology` (`build.py`), next to
`netscanner.neighbors` and for the same reason: it uses the discovery
decodings, and `netscanner.store` depends on neither.
- `netscanner.neighbors` gains `read_all_neighbors(conn, now, stale_after)`.
  It reads every neighbour entry, every local interface used, the devices by
  chassis, the addresses and the latest neighbour-table queries in batched
  lookups, then applies the existing per-entry match and candidacy.
  `read_device_neighbors` becomes the same function filtered to one device,
  so both views share one rule set and one test suite.
- `topology.build(views, devices)` is a pure function from those views and
  the device list to nodes, links and groups. Most tests run on it with
  plain fixtures, with no database.
- `topology.read(store)` opens one `REPEATABLE READ` connection, calls both,
  and writes nothing.

Alternatives: calling `read_device_neighbors` once per device (discarded:
N snapshots that could disagree, and N times the lookups); computing the
topology in SQL (discarded: the match rules live in Python, and duplicating
them would let the two views disagree); storing a link table (discarded:
the same staleness and recomputation problems that `add-device-neighbors`
D2 avoided).

### D2. Node identity — Decision
| Node | Key | Origin |
|---|---|---|
| Managed | the device id | the device itself (identity resolution, as today) |
| Unmanaged, LLDP with chassis id | `lldp:<subtype>:<chassis id>` | inferred, `topology-same-chassis` v1, when more than one entry has the key |
| Unmanaged, CDP | `cdp:<device id>` | inferred, `topology-same-chassis` v1, when more than one entry has the key |
| Unmanaged without chassis id | `entry:<entry id>` | the entry itself |
| Ambiguous | `ambiguous:<entry id>` | the conflicting match, with every candidate device and its evidence |

- An entry linked by the neighbour view ends on the linked device's managed
  node. The link carries the match's methods and evidence as the inferred
  identity of that end.
- A neighbour reported by several devices with the same key is one node
  (`lab-ap-01` in the lab). The merge assumes that a chassis id identifies
  one device (H3), so it is inferred, with the merged entry ids as
  evidence. A single entry is not "merged", so it carries no merge method.
- **Ambiguous cases.** An entry whose match is a conflict ends on its own
  ambiguous node, never on a managed one and never merged. Two unmanaged
  entries with the same chassis id but different system names are still
  merged: the chassis id is the identity rule, and the node lists both
  names. Hypothesis H3 is what is being trusted, and the evidence shows it.
- LLDP and CDP reports are never merged: an LLDP chassis id and a CDP device
  id are not comparable.
- An entry whose match is its own reporting device (a loop, or a shared
  chassis id) draws no link to itself. It is listed in the node's detail.
- **Managed devices without adjacencies** are always nodes, marked
  `isolated: true` and shown as "sin adyacencias conocidas" / "no known
  adjacencies". They are never hidden, except by the stale filter when they
  are stale. An isolated node does not mean that the device is
  disconnected. It means that no device, itself included, has reported an
  adjacency with it over LLDP or CDP. Examples: a firewall that does not
  send LLDP (the lab's `srx-01` discovered alone, whose `lldpRemTable` is
  empty and which nobody else reports), a device whose neighbours are not in
  the inventory and do not run LLDP, or a device whose neighbour tables did
  not answer (its LLDP and CDP states, D6, tell these apart). Inferring its
  links from MAC or ARP tables (RF-20) is out of scope for this change.

### D3. Links and their classification — Decision
An **end** is a node plus a port:
- for the reporting device, the mapped interface, or the local port number
  with the mapping failure;
- for the remote end, the remote port id and subtype.

Reports from the same side with the same local port, the same remote node
and the same remote port are one link: for example the same neighbour over
LLDP and CDP towards a managed node. Any difference keeps separate links.

**Confirmed** (`topology-mutual-adjacency` v1, inferred) when entry `e_A` of
device A and entry `e_B` of device B satisfy all of these:
1. `e_A` is linked to B and `e_B` is linked to A;
2. `e_A`'s remote port (subtype and id) equals the local port id and subtype
   that B advertises for `e_B`'s local port (LLDP `local_map.local_port_id`);
3. the same holds the other way round.

For CDP, the remote port (`cdpCacheDevicePort`) must equal the `ifName` of
the other side's mapped local interface. CDP carries no port subtype, and
`ifName` is what the neighbour view exposes. The two entries become one
link with both as supporting entries. The confirmation is inferred: it
assumes that two coherent reports describe the same cable.

**Seen from one side** in every other case. When A and B report each other
but no pair of their entries satisfies 2 and 3, each entry stays a one-sided
link with `mutual_ports_disagree: true`, so a cabling or mapping problem is
visible instead of hidden.

The **existence** of a link is observed: each supporting entry was read
from a device. Its **remote identity** is inferred (D2). The API sends both
the observed origin of the adjacency and the inferred identity, and the map
shows both.

### D4. Staleness — Decision
- A link is stale when all its supporting entries are stale (the `entry`
  group's staleness).
- An unmanaged or ambiguous node is stale when all entries that support it
  are stale.
- A managed node is stale when its `system` group is stale.
- A group is stale when all its members are stale.

Nothing is removed. The response marks stale elements, and the client hides
them with the filter. A confirmed link with one stale side stays current,
and its detail shows which side is stale. Presence (`absent`) is shown in
the detail but is not part of the filter, which is about staleness.

### D5. Groups — Decision
Computed in the backend, so the map, the table and the tests agree.
**Criterion:** unmanaged, non-ambiguous nodes
1. whose links all end on one and the same managed device,
2. of the same **kind**,
3. at least **3** of them.

The kind comes from the decoded capabilities of the node's entries (the
union, if merged), first match wins:

| Kind | Capabilities |
|---|---|
| `telephone` | LLDP telephone |
| `wlan_access_point` | LLDP wlanAccessPoint |
| `router` | LLDP or CDP router |
| `switch` | LLDP bridge, CDP switch or CDP transparentBridge |
| `station` | LLDP stationOnly or CDP host |
| `other` | anything else that was decoded |
| `unknown` | no capability retrieved |

A phone usually advertises bridge and telephone together, so telephone comes
first. The threshold 3 avoids folding a pair, which is as readable unfolded.
It is a constant, not a setting, until the evaluation shows otherwise. The
group id is `group:<device id>:<kind>`. Groups are collapsed by default in
the web.

### D6. API shape, size and ceiling — Decision
`GET /api/topology` returns:
```
{
  "generated_at": "...", "stale_after_seconds": 604800,
  "counts": {"nodes": 11, "links": 11, "groups": 1}, "max_elements": 5000,
  "nodes": [{"id": "device:2", "kind": "managed", "device_id": 2, "name": "lab-sw-01",
             "management_address": "10.99.0.2", "isolated": false, "stale": false, "last_seen_at": "...",
             "neighbor_tables": {"lldp": "ok", "lldp_man_addr": "ok", "cdp": "empty"}},
            {"id": "lldp:4:02:00:00:aa:03:00", "kind": "unmanaged", "name": "lab-ap-01",
             "role": "wlan_access_point", "group": null, "stale": false,
             "identity": {"origin": "inferred", "method": "topology-same-chassis", "entry_ids": [7, 31]}},
            {"id": "ambiguous:44", "kind": "ambiguous", "candidates": [{"device_id": 1, "methods": ["..."]}]}],
  "links": [{"id": "link:7+31", "class": "confirmed", "mutual_ports_disagree": false, "stale": false,
             "ends": [{"node": "device:2", "interface_id": 523, "if_name": "ge-0/0/22", "port_id": "ge-0/0/22"},
                      {"node": "device:4", "interface_id": 812, "if_name": "ge-0/0/0", "port_id": "ge-0/0/0"}],
             "origin": "observed", "methods": ["topology-mutual-adjacency"],
             "identity": [{"end": 1, "origin": "inferred", "methods": ["neighbor-chassis-id", "neighbor-management-address"]}],
             "entries": [{"id": 7, "device_id": 2, "protocol": "lldp", "last_seen_at": "...", "stale": false, "presence": "present"}]}],
  "groups": [{"id": "group:4:telephone", "device_id": 4, "kind": "telephone", "count": 4,
              "members": ["lldp:4:02:00:00:aa:07:02", "..."], "stale": false}]
}
```
The response carries summaries and ids, not full evidence. The panel fetches
the evidence of an entry from `GET /api/devices/{id}/neighbors`, which
already returns it. That keeps the topology small.

**Size.**
- About 0.3 KB per node and 0.5 KB per link with one entry.
- The lab: 11 nodes (4 managed, 7 unmanaged) and 11 links, under 10 KB.
- A large site of the evaluation, as an assumption: 150 managed devices and
  2,000 neighbours, mostly phones. That is about 2,150 nodes and 2,200
  links, around 1.7 MB uncompressed. It is served compressed, if the web
  container compresses JSON as it does for the other routes, and it is
  checked in the evaluation.

**Ceiling.** `NETSCANNER_TOPOLOGY_MAX_ELEMENTS`, nodes plus links: 5000 by
default, between 100 and 50000, validated at start-up and documented in
`.env.example`. Above it, the API answers 422 with `topology_limit`, the
count and the ceiling. A partial map would look complete and mislead, so
none is returned. Scoping the topology by site or by device is left to a
later change, if the evaluation needs it.

Alternatives: pagination (discarded: a graph cut into pages loses its
links); streaming (discarded: Cytoscape needs the whole graph before laying
it out).

### D7. Map library: Cytoscape.js 3.35.0, with no layout extension — Decision (closed in `openspec/config.yaml`)
- **Version.** `cytoscape@3.35.0`, pinned exactly, without a range. It was
  published on 2026-11-10, more than two weeks before this proposal (npm
  registry). MIT licence. No runtime dependencies. It ships its own
  TypeScript types (`index.d.ts`), so `@types/cytoscape` is not added.
- **Layout.** The built-in `cose` (force-directed). It needs no extension
  and handles hundreds of nodes. Groups are collapsed in the data (D5), not
  as compound nodes, so the layout never has to place compounds.
  Extensions considered and not added:
  - `cytoscape-fcose`: better quality on large graphs, but it brings two
    more packages (`cose-base`, `layout-base`) to pin and audit;
  - `cytoscape-dagre`: hierarchical, but networks are not trees;
  - `cytoscape-cola`: an extra solver dependency.

  If the evaluation shows that `cose` gives unreadable maps at real sizes, a
  later change adds `fcose` with its own justification.
- **Loading.** The page imports Cytoscape dynamically, so it is a separate
  Vite chunk. The other pages do not load it.
- **Alternatives:**
  - React Flow, the initial candidate (MIT): DOM nodes slow down with
    thousands of elements, and it needs a separate layout library.
  - vis-network: larger, and has a dual licence.
  - sigma.js with graphology: WebGL, more packages.

  Cytoscape keeps the API independent of the library: it consumes the API's
  nodes and links through one mapping function (D8), as the project
  context requires.

### D8. Web page — Decision
- Route `/topology`, in the navigation, with these parts:
  - **Controls.** Stale filter, expand all and collapse all, zoom in, zoom
    out and fit. All of them are buttons or checkboxes.
  - **Map.** A container with `role="img"` and an `aria-label` that states
    the counts.
  - **Legend.** Node types by shape and colour; link types by line style
    (confirmed solid, one-sided dashed, mutual report with different ports
    dotted), so they never depend on colour alone. Inferred identities carry
    an "inferred" marker.
  - **Detail panel** (`aside`):
    - managed node: name, management address, neighbour table states, its
      links, a link to `/devices/{id}`;
    - unmanaged node: kind, names, the merge method;
    - ambiguous node: its candidates with links;
    - group: count, members, expand or collapse;
    - link: class, ends, supporting entries with age and staleness, the
      identity methods, and a "show evidence" action that loads the
      neighbour view of the device.
  - **Table** of nodes and of links: the keyboard and screen-reader
    alternative. Selecting a row selects the element on the map and opens
    the panel, and selecting on the map highlights the row.
- A pure function `toElements(topology, {hideStale, expanded})` turns the
  API response into Cytoscape elements. It is tested on its own. The map
  component creates the Cytoscape instance in an effect and only calls that
  function. The component tests mock the `cytoscape` module, because jsdom
  has no canvas. They check the elements passed, the styles chosen, the
  panel, the filter, the groups and the table, in both languages.
- Every text, kind, class, state and method name is in `es.json` and
  `en.json`.

### D9. Lab — Decision
A new synthetic switch `lab-sw-03` at 10.99.0.4, generated like the others
from the fixed seed. It is Juniper-like, with a generic Juniper enterprise sysObjectID,
12 ports `ge-0/0/0` to `ge-0/0/11`, a bridge and LLDP chassis MAC of
`02:00:00:aa:06:00`, an `ifTable`/`ifXTable`, its address, and LLDP local
data, local ports, remote table and management addresses.

| Switch | Local port | Neighbour | Chassis | Remote port | Capabilities | Management address |
|---|---|---|---|---|---|---|
| `lab-sw-01` | `ge-0/0/22` (new) | `lab-sw-03` | `02:00:00:aa:06:00` | `ge-0/0/0` | `20` bridge | 10.99.0.4 |
| `lab-sw-03` | `ge-0/0/0` | `lab-sw-01` | `02:00:00:aa:01:00` | `ge-0/0/22` | `20` bridge | 10.99.0.2 |
| `lab-sw-03` | `ge-0/0/1` | `lab-ap-01` | `02:00:00:aa:03:00` | `eth0` | `10` WLAN access point | 203.0.113.10 |
| `lab-sw-03` | `ge-0/0/2` to `ge-0/0/5` | `lab-ph-02` to `lab-ph-05` | `02:00:00:aa:07:02` to `07:05` | `eth0` | `24` bridge and telephone | none |

The phones have no management address, so they add no candidate, no query
and no timeout to the lab run. The values are invented and the manifest
says so. `srx-01` is not modified, and its byte-identity test still holds.
`docker-compose.lab.yml` gets a service `lab-sw-03` at 10.99.0.4, and the
test fixture serves it on a local port like the others.

**Effect on the end-to-end run** (seeds `srx-01`, `lab-sw-01`, 10.99.0.9;
depth 1):
- `lab-sw-03` is reached through LLDP at depth 1;
- its candidates at depth 2 (10.99.0.2, 203.0.113.10) are already in the
  run and are dropped;
- so there are four devices and six candidates, and the count per reason
  stays `{no_response: 1, out_of_scope: 1}`.

The tests, the stack test (`LAB_DEVICES`) and the specs that said three
devices or five neighbours change accordingly.

**The cases** each need:
- **confirmed:** `lab-sw-01` ↔ `lab-sw-03`;
- **seen from one side:** `lab-sw-01` → `lab-sw-02` and → `srx-01`;
- **reported by two devices:** `lab-ap-01`;
- **group:** the four phones of `lab-sw-03`;
- **stale:** a test runs the lab, runs it again a few seconds later with
  `lab-sw-03` excluded, and reads the topology with a staleness period of a
  few seconds. The links that only `lab-sw-03` reports, and its phone group,
  are stale. The confirmed link and `lab-ap-01` are not, because
  `lab-sw-01` still reports them. The stack test does not test staleness,
  because that would need a Compose-wide setting.

### D10. Tests — Decision
- **`topology.build` on fixtures:**
  - every node kind;
  - same-chassis merge, CDP merge, no merge without a chassis id, LLDP and
    CDP not merged;
  - conflict leading to an ambiguous node, and a self-match;
  - confirmed links, one-sided links, ports that disagree, CDP coherence by
    interface name, and LLDP and CDP of one adjacency merged;
  - the staleness rules;
  - group criterion, kinds and their order, the threshold, and nodes of two
    devices excluded.
- **`read_all_neighbors`:** equal to `read_device_neighbors` per device on
  the lab; one snapshot; no query or write.
- **Lab end to end:** the five cases of D9, and no SNMP query sent by the
  read.
- **API:** 200 on the lab, 422 `topology_limit` with a small ceiling, 401
  without a session (picked up by the route enumeration test), and the
  setting's validation.
- **Web (Vitest, `cytoscape` mocked):** `toElements`, legend, panel for
  each element type, the stale filter, collapsing and expanding, the table
  and its selection, keyboard focus order, `topology_limit`, and both
  languages.
- **Stack test:** the topology through the web port, with four managed
  nodes, the confirmed link and the phone group.

## Data model and security impact

- **No migration and nothing stored.** The registry gains
  `topology-same-chassis` and `topology-mutual-adjacency` (inferred, v1),
  documented in `docs/provenance.md`.
- **One setting**, `NETSCANNER_TOPOLOGY_MAX_ELEMENTS`, read by the API only.
- **Security.** The route is read-only and behind the session, and it sends
  no SNMP traffic. Topology data is sensitive: it appears only in that
  response, is never logged, and errors use the generic messages of the
  inventory routes.
- **The new dependency** is pinned exactly and has no transitive runtime
  dependencies. The lock file records its integrity hash, and CI installs
  it with `npm ci`.

## Risks / Trade-offs

- [`cose` gives tangled layouts on large maps] → groups reduce the nodes
  shown, the table works at any size, and `fcose` is the fallback named in
  D7.
- [Two devices of an HA cluster share a chassis id, so the neighbour view
  returns a conflict] → the topology shows an ambiguous node instead of
  picking one. Hypothesis H3 stays pending.
- [Port ids that devices format differently, such as a short name against a
  long one, keep links one-sided with `mutual_ports_disagree`] → the case is
  visible, not hidden. A normalisation rule would be a heuristic with its own
  method, and it is left for when the evaluation shows the formats
  (**Hypothesis T1**: real Juniper and Fortinet devices advertise the same
  string as port id that their neighbours receive. Verify in OE6 by listing
  mutual reports with different ports, per model).
- [The ceiling refuses a large network outright] → the error says why and
  how big. The ceiling can be raised, and scoping is a possible later
  change.
- [The response grows with phones and access points] → groups do not
  reduce the response, because members are needed to expand. The size
  estimate of D6 is checked in the evaluation.

## Open Questions

None. The library decision is closed in `openspec/config.yaml` with this
change.
