/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// From the API's plain topology to map elements (add-topology-view D8,
// refresh-ui-style D8). Pure: no Cytoscape import, so the map library only
// ever sees what this returns, and the table uses the same visibility rules.
//
// - Groups are collapsed unless their id is in `expanded`: the members are
//   hidden, a group node shows the kind and the count, and the links of the
//   members become one link from the device to the group. An expanded group
//   is drawn as a container node that holds its visible members.
// - With `hideStale`, stale nodes, links and groups are left out, together
//   with the links whose end is left out.
// - Elements come out sorted, members of a group together, and the layout
//   options are fixed, so the same topology gives the same positions.
// - A link end whose identity is inferred gets the class inferred-source or
//   inferred-target: a mark at that end, not a line style.
// - A managed node whose vendor is known shows it with its origin mark.
import type { TFunction } from 'i18next'

import type { Topology, TopologyGroup, TopologyLink, TopologyNode, Value } from '../api'

export type ElementOptions = { hideStale: boolean; expanded: ReadonlySet<string> }

// The vendor of a device, with its origin, from the device list.
export type VendorMark = { name: string; origin: 'observed' | 'inferred' }
export type Vendors = ReadonlyMap<number, VendorMark>

export type MapNode = {
  group: 'nodes'
  data: { id: string; label: string; kind: string; ref: string; sort: string; parent?: string }
  classes: string
}

export type MapEdge = {
  group: 'edges'
  data: { id: string; source: string; target: string; ref: string }
  classes: string
}

export type Visible = {
  nodes: TopologyNode[]
  groups: TopologyGroup[] // collapsed groups shown as one node
  containers: TopologyGroup[] // expanded groups with at least one member shown
  links: TopologyLink[]
  // Where each visible end lands: the node itself, or its collapsed group.
  landing: (nodeId: string) => string
}

export const CONTAINER_PREFIX = 'container:'

export function containerId(groupId: string): string {
  return `${CONTAINER_PREFIX}${groupId}`
}

export function visible(topology: Topology, { hideStale, expanded }: ElementOptions): Visible {
  const collapsed = topology.groups.filter((g) => !expanded.has(g.id) && !(hideStale && g.stale))
  const groupOf = new Map<string, string>()
  for (const g of collapsed) for (const member of g.members) groupOf.set(member, g.id)
  const shown = topology.nodes.filter((n) => !groupOf.has(n.id) && !(hideStale && n.stale))
  const shownIds = new Set(shown.map((n) => n.id))
  const containers = topology.groups.filter((g) => expanded.has(g.id) && g.members.some((m) => shownIds.has(m)))
  const present = new Set([...shownIds, ...collapsed.map((g) => g.id)])
  const landing = (nodeId: string) => groupOf.get(nodeId) ?? nodeId
  const links = topology.links.filter(
    (l) => !(hideStale && l.stale) && l.ends.every((e) => present.has(landing(e.node))),
  )
  return { nodes: shown, groups: collapsed, containers, links, landing }
}

export function vendorOf(value: Value | undefined): VendorMark | null {
  if (!value || value.state !== 'value' || (value.origin !== 'observed' && value.origin !== 'inferred')) return null
  if (typeof value.value !== 'string' || value.value.trim() === '') return null
  return { name: value.value.trim(), origin: value.origin }
}

export function nodeLabel(node: TopologyNode, t: TFunction, vendor?: VendorMark | null): string {
  if (node.kind === 'ambiguous') return t('topology.ambiguous_label', { name: node.name ?? '?' })
  const name = node.name ?? (node.device_id !== null ? t('device.title', { id: node.device_id }) : node.id)
  const lines = [name]
  if (vendor) lines.push(`${vendor.name} · ${t(`provenance.${vendor.origin}`)}`)
  if (node.isolated) lines.push(t('topology.isolated'))
  return lines.join('\n')
}

export function groupLabel(group: TopologyGroup, t: TFunction): string {
  return t('topology.group_label', { kind: t(`topology.kind.${group.kind}`), count: group.members.length })
}

const byId = <T extends { id: string }>(a: T, b: T) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)

// Each node sorts first by its anchor, the position of the managed device it
// hangs from (its own position for a managed device, the first linked managed
// device otherwise), so neighbours sit under their own switch. Members of one
// group then share their sort prefix, so they sit together at their depth of
// the layout (design D8, first hypothesis).
function sortKey(anchor: number, id: string, group: string | null): string {
  return `${String(anchor).padStart(6, '0')}\u0000${group ?? id}\u0000${id}`
}

const UNLINKED = 999999

// The anchor of every visible node and collapsed group, from the links as
// drawn (members of a collapsed group count as the group). Unlinked nodes go
// after every anchored one.
function anchors(nodes: TopologyNode[], links: TopologyLink[], landing: (id: string) => string): Map<string, number> {
  const managed = new Map(
    nodes
      .filter((n) => n.kind === 'managed')
      .map((n) => n.id)
      .sort()
      .map((id, index) => [id, index]),
  )
  const out = new Map(managed)
  for (const link of links) {
    const [a, b] = link.ends.map((e) => landing(e.node))
    for (const [end, other] of [[a, b], [b, a]]) {
      const root = managed.get(other)
      if (managed.has(end) || root === undefined) continue
      out.set(end, Math.min(out.get(end) ?? UNLINKED, root))
    }
  }
  return out
}

function endClasses(link: TopologyLink): string[] {
  const inferred = new Set(link.identity.filter((i) => i.origin === 'inferred').map((i) => i.end))
  return [inferred.has(0) ? 'inferred-source' : '', inferred.has(1) ? 'inferred-target' : '']
}

export function toElements(
  topology: Topology,
  options: ElementOptions,
  t: TFunction,
  vendors: Vendors = new Map(),
): (MapNode | MapEdge)[] {
  const { nodes, groups, containers, links, landing } = visible(topology, options)
  const anchor = anchors(nodes, links, landing)
  const anchorOf = (id: string) => anchor.get(id) ?? UNLINKED
  const containerOf = new Map<string, string>()
  for (const g of containers) for (const member of g.members) containerOf.set(member, containerId(g.id))
  const out: MapNode[] = []
  for (const group of [...containers].sort(byId)) {
    out.push({
      group: 'nodes',
      data: { id: containerId(group.id), label: groupLabel(group, t), kind: 'container', ref: group.id, sort: sortKey(Math.min(...group.members.map(anchorOf)), group.id, group.id) },
      classes: ['group-container', group.stale ? 'stale' : ''].filter(Boolean).join(' '),
    })
  }
  for (const node of [...nodes].sort(byId)) {
    const vendor = node.kind === 'managed' && node.device_id !== null ? (vendors.get(node.device_id) ?? null) : null
    const classes = [node.kind, node.isolated ? 'isolated' : '', node.stale ? 'stale' : ''].filter(Boolean)
    const parent = containerOf.get(node.id)
    out.push({
      group: 'nodes',
      data: {
        id: node.id,
        label: nodeLabel(node, t, vendor),
        kind: node.kind,
        ref: node.id,
        sort: sortKey(
          parent ? Math.min(...(containers.find((g) => g.id === node.group)?.members ?? [node.id]).map(anchorOf)) : anchorOf(node.id),
          node.id,
          parent ? (node.group ?? null) : null,
        ),
        ...(parent ? { parent } : {}),
      },
      classes: classes.join(' '),
    })
  }
  for (const group of [...groups].sort(byId)) {
    out.push({
      group: 'nodes',
      data: { id: group.id, label: groupLabel(group, t), kind: 'group', ref: group.id, sort: sortKey(anchorOf(group.id), group.id, null) },
      classes: ['group', group.stale ? 'stale' : ''].filter(Boolean).join(' '),
    })
  }
  const edges: MapEdge[] = []
  const groupEdges = new Map<string, MapEdge>()
  for (const link of [...links].sort(byId)) {
    const [source, target] = link.ends.map((e) => landing(e.node))
    const linkClass = link.class === 'confirmed' ? 'confirmed' : 'one-sided'
    const classes = [linkClass, link.mutual_ports_disagree ? 'disagree' : '', ...endClasses(link), link.stale ? 'stale' : '']
    if (source !== link.ends[0].node || target !== link.ends[1].node) {
      // A member of a collapsed group: one link from the device to the group.
      const id = `${source}->${target}`
      if (!groupEdges.has(id)) {
        groupEdges.set(id, {
          group: 'edges',
          data: { id, source, target, ref: target.startsWith('group:') ? target : source },
          classes: 'group-link',
        })
      }
      continue
    }
    edges.push({
      group: 'edges',
      data: { id: link.id, source, target, ref: link.id },
      classes: classes.filter(Boolean).join(' '),
    })
  }
  return [...out, ...edges, ...[...groupEdges.values()].sort(byIdData)]
}

function byIdData(a: MapEdge, b: MapEdge): number {
  return a.data.id < b.data.id ? -1 : a.data.id > b.data.id ? 1 : 0
}

// --- Layout (design D8) ------------------------------------------------------------

export type LayoutOptions = {
  name: 'breadthfirst'
  roots: string[] | undefined
  directed: false
  animate: false
  fit: false
  avoidOverlap: true
  nodeDimensionsIncludeLabels: false
  spacingFactor: number
  boundingBox: { x1: number; y1: number; w: number; h: number }
  depthSort: (a: { data: (key: string) => string }, b: { data: (key: string) => string }) => number
}

export const CARD = { width: 172, height: 58 }
const GAP = { x: 32, y: 72 }

// Fixed options: sorted managed roots, no animation, no fit and a bounding box
// computed from the elements only, so the model positions do not depend on the
// container's size and the same elements land in the same places. The width
// is sized for the widest row: managed roots on one row, their neighbours on
// the next (measured with the real Cytoscape in layout.test.ts).
export function layoutOptions(elements: (MapNode | MapEdge)[]): LayoutOptions {
  const nodes = elements.filter((e): e is MapNode => e.group === 'nodes' && e.data.kind !== 'container')
  const roots = nodes.filter((n) => n.data.kind === 'managed').map((n) => n.data.id)
  const widestRow = Math.max(roots.length, nodes.length - roots.length, 4)
  return {
    name: 'breadthfirst',
    roots: roots.length > 0 ? roots : undefined,
    directed: false,
    animate: false,
    fit: false,
    avoidOverlap: true,
    nodeDimensionsIncludeLabels: false,
    spacingFactor: 1.15,
    boundingBox: { x1: 0, y1: 0, w: widestRow * (CARD.width + GAP.x), h: 3 * (CARD.height + GAP.y) },
    depthSort: (a, b) => {
      const [x, y] = [a.data('sort'), b.data('sort')]
      return x < y ? -1 : x > y ? 1 : 0
    },
  }
}

// Links between two nodes on the same row of the layout (managed roots, for
// example) would run straight through the cards between them, and taxi links
// cannot leave the row. They are drawn as arcs over the row instead, higher
// the farther apart their ends are, so they clear every card in between
// (design D8, second hypothesis). Returns the arc's control-point distance, or
// null for a link between rows.
export function sameRowArc(source: { x: number; y: number }, target: { x: number; y: number }): number | null {
  if (Math.abs(source.y - target.y) >= 1) return null
  const dx = target.x - source.x
  const height = Math.max(CARD.height, Math.abs(dx) * 0.3)
  return dx >= 0 ? -height : height
}
