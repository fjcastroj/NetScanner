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

// --- Rows and routed links (refresh-ui-style D8, after the lab review) -------------
//
// The breadthfirst layout gives the rows and the order inside each row. Its
// row is as wide as the bounding box, so a row of eight phones shrank the
// whole map and its text. `arrangeRows` then places every row again,
// compactly and centred, and lays the members of an expanded group out as a
// grid of about √n columns inside its container. The same input gives the
// same positions.
//
// Taxi links leave every card from its centre, so two links of one card
// shared their first leg, and dashed lines drawn over each other looked solid
// (confirmed). `routeLinks` gives every link its own port on each card it
// touches and its own lane in the gap between rows; a link into a container
// row other than the first runs down beside the container and enters it
// through the gap above that row. The container's label is under it, so no
// link crosses it. Same-row links stay arcs (`sameRowArc`).
// `overlappingSegments` is the check that no two links share a stretch.

// `margin`: room between routes and the border of a container (about 24 px
// to the drawn border, which is 2.5 px outside the box); `clear`: room
// between a card and the first lane below it; `colGap`: between the columns
// of an expanded group (no link runs down there).
export const ROWS = { gapX: 36, gapY: 96, innerGapY: 40, pad: 14, label: 20, lane: 8, margin: 26, clear: 12, colGap: 24 }

// Width over height of the map at 1440 px (about 800 x 560 px): the shape the
// arrangement aims at, so the fitted map keeps its labels as large as it can.
export const MAP_ASPECT = 800 / 560

export type Point = { x: number; y: number }
export type Placed = { id: string; x: number; y: number; parent?: string }

type Grid = { container: string; col: number; row: number }

// `hasLeft` and `hasRight`: whether another item of the row is on that side.
// `laneLeft` and `laneRight`: where the lanes of the strip on that side go
// (from `lo` to `hi`), for links down to the container's rows other than the
// first. Two containers that share a strip get the same range.
export type LaneRange = { lo: number; hi: number }
export type ContainerBox = {
  x1: number
  x2: number
  y1: number
  y2: number
  cols: number
  rows: number
  hasLeft: boolean
  hasRight: boolean
  laneLeft: LaneRange
  laneRight: LaneRange
}

// The side a link comes down to reach a member below the first row: the
// side with a neighbour in the row when only one has one (no strip is added
// at the edge of the map), otherwise the side nearer the member's column.
export function entrySide(box: Pick<ContainerBox, 'hasLeft' | 'hasRight' | 'cols'>, col: number): 'left' | 'right' {
  if (box.hasLeft !== box.hasRight) return box.hasLeft ? 'left' : 'right'
  return col < box.cols / 2 ? 'left' : 'right'
}

export type Arranged = {
  positions: Map<string, Point>
  rows: { top: number; bottom: number }[]
  rowOf: Map<string, number>
  grid: Map<string, Grid>
  containers: Map<string, ContainerBox>
}

const byXThenId = (a: Placed, b: Placed) => a.x - b.x || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)

export function gridColumns(members: number): number {
  return Math.max(1, Math.ceil(Math.sqrt(members)))
}

// Rows placed again, compactly (design D8). The members of an expanded group
// form a grid inside their container: of all column counts, the one whose
// whole map best fits the map's shape (`aspect`), so that a large group goes
// on more rows rather than shrinking every label. The gap below a row grows
// with the links that cross it, so each keeps a lane at least `ROWS.lane` from
// the next.
export function arrangeRows(placed: Placed[], links: LinkEnds[] = [], aspect = MAP_ASPECT): Arranged {
  const largest = Math.max(1, ...[...countBy(placed.filter((p) => p.parent).map((p) => p.parent!)).values()])
  let best: { arranged: Arranged; score: number; distance: number } | undefined
  for (let most = 1; most <= largest; most++) {
    const arranged = arrangeWith(placed, links, (n) => Math.min(n, most))
    const { w, h } = extent(arranged)
    const score = Math.min(aspect / w, 1 / h)
    const distance = Math.abs(most - gridColumns(largest))
    // Ties (within 1 %) go to the column count nearest √n.
    if (!best || score > best.score * 1.01 || (score > best.score * 0.99 && distance < best.distance)) {
      best = { arranged, score, distance }
    }
  }
  return best!.arranged
}

function countBy(keys: string[]): Map<string, number> {
  const out = new Map<string, number>()
  for (const k of keys) out.set(k, (out.get(k) ?? 0) + 1)
  return out
}

// Width and height of an arrangement, cards and containers with their labels.
function extent(arranged: Arranged): { w: number; h: number } {
  const { width: W, height: H } = CARD
  const xs: number[] = []
  const ys: number[] = []
  for (const p of arranged.positions.values()) {
    xs.push(p.x - W / 2, p.x + W / 2)
    ys.push(p.y - H / 2, p.y + H / 2)
  }
  for (const b of arranged.containers.values()) {
    xs.push(b.x1, b.x2)
    ys.push(b.y1, b.y2 + ROWS.label)
  }
  return { w: Math.max(...xs) - Math.min(...xs) || 1, h: Math.max(...ys) - Math.min(...ys) || 1 }
}

function arrangeWith(placed: Placed[], links: LinkEnds[], columns: (members: number) => number): Arranged {
  const { width: W, height: H } = CARD
  const { gapX, gapY, innerGapY, pad, label } = ROWS
  // Members of one container stay together, in the row of their first member.
  const members = new Map<string, Placed[]>()
  for (const p of placed) if (p.parent) members.set(p.parent, [...(members.get(p.parent) ?? []), p])
  const rowKeys = [...new Set(placed.map((p) => Math.round(p.y)))].sort((a, b) => a - b)
  type Item = { kind: 'card'; card: Placed } | { kind: 'container'; id: string; cards: Placed[] }
  const items: Item[][] = rowKeys.map(() => [])
  const seen = new Set<string>()
  for (const p of [...placed].sort(byXThenId)) {
    if (p.parent) {
      if (seen.has(p.parent)) continue
      seen.add(p.parent)
      const cards = [...members.get(p.parent)!].sort(byXThenId)
      const row = rowKeys.indexOf(Math.min(...cards.map((c) => Math.round(c.y))))
      items[row].push({ kind: 'container', id: p.parent, cards })
    } else {
      items[rowKeys.indexOf(Math.round(p.y))].push({ kind: 'card', card: p })
    }
  }
  // Links that cross the gap below each row: their upper end is in it.
  const rowIndex = new Map<string, number>()
  items.forEach((row, index) => {
    for (const item of row) for (const card of item.kind === 'card' ? [item.card] : item.cards) rowIndex.set(card.id, index)
  })
  const crossing = items.map(() => 0)
  const between = new Map<string, number>()
  for (const link of links) {
    const [a, b] = [rowIndex.get(link.source), rowIndex.get(link.target)]
    if (a === undefined || b === undefined || a === b) continue
    crossing[Math.min(a, b)] += 1
    const lower = a > b ? link.source : link.target
    between.set(lower, (between.get(lower) ?? 0) + 1)
  }
  // A strip is wide enough for a lane per link down it, `ROWS.margin` from a
  // container and `ROWS.clear` from a card or from nothing.
  const room = (item: Item | undefined) => (item?.kind === 'container' ? ROWS.margin : ROWS.clear)
  const strip = (lanes: number, a: Item | undefined, b: Item | undefined) =>
    lanes === 0 ? gapX : Math.max(gapX, room(a) + room(b) + (lanes - 1) * ROWS.lane)
  const out: Arranged = { positions: new Map(), rows: [], rowOf: new Map(), grid: new Map(), containers: new Map() }
  let top = 0
  items.forEach((row, index) => {
    // Rows are ordered by the x of their first card: containers sit where their members were.
    row.sort((a, b) => byXThenId(a.kind === 'card' ? a.card : a.cards[0], b.kind === 'card' ? b.card : b.cards[0]))
    const size = (item: Item, i: number) => {
      if (item.kind === 'card') return { w: W, h: H, cols: 1, rows: 1, left: 0, right: 0 }
      const cols = columns(item.cards.length)
      const rows = Math.ceil(item.cards.length / cols)
      // Links to members below the first row come down beside the container,
      // on the side given by entrySide (see routeLinks).
      const sides = { hasLeft: i > 0, hasRight: i < row.length - 1, cols }
      let [left, right] = [0, 0]
      item.cards.forEach((card, k) => {
        if (k < cols) return
        if (entrySide(sides, k % cols) === 'left') left += between.get(card.id) ?? 0
        else right += between.get(card.id) ?? 0
      })
      const w = cols * W + (cols - 1) * ROWS.colGap + 2 * pad
      return { w, h: label + 2 * pad + rows * H + (rows - 1) * innerGapY, cols, rows, left, right }
    }
    const sizes = row.map(size)
    const gaps = sizes.slice(1).map((s, i) => strip(sizes[i].right + s.left, row[i], row[i + 1]))
    const hasContainer = row.some((i) => i.kind === 'container')
    // Single cards line up with the first row of members; a container's label is under its box.
    const cardTop = top + (hasContainer ? pad : 0)
    const height = Math.max(H + cardTop - top, ...sizes.map((s) => s.h))
    let x = -(sizes.reduce((sum, s) => sum + s.w, 0) + gaps.reduce((sum, g) => sum + g, 0)) / 2
    row.forEach((item, i) => {
      const s = sizes[i]
      if (item.kind === 'card') {
        out.positions.set(item.card.id, { x: x + W / 2, y: cardTop + H / 2 })
        out.rowOf.set(item.card.id, index)
      } else {
        // The lanes of each strip keep `room` from the items on both sides.
        const leftWidth = i > 0 ? gaps[i - 1] : strip(s.left, undefined, item)
        const rightWidth = i < gaps.length ? gaps[i] : strip(s.right, item, undefined)
        const box = {
          ...{ x1: x, x2: x + s.w, y1: top, y2: top + s.h - label, cols: s.cols, rows: s.rows },
          hasLeft: i > 0,
          hasRight: i < gaps.length,
          laneLeft: { lo: x - leftWidth + room(row[i - 1]), hi: x - ROWS.margin },
          laneRight: { lo: x + s.w + ROWS.margin, hi: x + s.w + rightWidth - room(row[i + 1]) },
        }
        out.containers.set(item.id, box)
        item.cards.forEach((card, k) => {
          const col = k % s.cols
          const r = Math.floor(k / s.cols)
          out.positions.set(card.id, {
            x: box.x1 + pad + col * (W + ROWS.colGap) + W / 2,
            y: box.y1 + pad + r * (H + innerGapY) + H / 2,
          })
          out.rowOf.set(card.id, index)
          out.grid.set(card.id, { container: item.id, col, row: r })
        })
      }
      x += s.w + (gaps[i] ?? 0)
    })
    out.rows.push({ top, bottom: top + height })
    top += height + Math.max(gapY, ROWS.clear + ROWS.margin + Math.max(0, crossing[index] - 1) * ROWS.lane)
  })
  return out
}

export type LinkEnds = { id: string; source: string; target: string }

// Evenly spread values strictly inside (lo, hi): the i-th of n.
const lane = (lo: number, hi: number, i: number, n: number) => lo + ((hi - lo) * (i + 1)) / (n + 1)
// The i-th of n values from lo to hi, both included (one value: the middle).
const spread = (lo: number, hi: number, i: number, n: number) => (n === 1 ? (lo + hi) / 2 : lo + ((hi - lo) * i) / (n - 1))

// Every link between rows, as a polyline from its source end to its target
// end: the ends sit on the cards' borders, every segment is horizontal or
// vertical. Links within one row are left out (they are arcs).
export function routeLinks(arranged: Arranged, links: LinkEnds[]): Map<string, Point[]> {
  const { width: W, height: H } = CARD
  const pos = (id: string) => arranged.positions.get(id)!
  type Leg = { link: LinkEnds; upper: string; lower: string }
  const legs: Leg[] = []
  for (const link of links) {
    const [rs, rt] = [arranged.rowOf.get(link.source), arranged.rowOf.get(link.target)]
    if (rs === undefined || rt === undefined || rs === rt) continue
    legs.push(rs < rt ? { link, upper: link.source, lower: link.target } : { link, upper: link.target, lower: link.source })
  }
  // Ports: one per link on the bottom of its upper card and the top of its
  // lower card, ordered by where the link goes (`toward`), so links do not
  // cross there.
  const ports = (side: 'upper' | 'lower', toward: (leg: Leg) => number) => {
    const byCard = new Map<string, Leg[]>()
    for (const leg of legs) byCard.set(leg[side], [...(byCard.get(leg[side]) ?? []), leg])
    const out = new Map<string, number>()
    for (const [card, list] of byCard) {
      list.sort((a, b) => toward(a) - toward(b) || (a.link.id < b.link.id ? -1 : 1))
      list.forEach((leg, i) => out.set(leg.link.id, pos(card).x + lane(-W / 2, W / 2, i, list.length)))
    }
    return out
  }
  const lowerPort = ports('lower', (leg) => pos(leg.upper).x)
  // A lower end in a container row other than the first comes down beside the
  // container, in a lane of the strip on the side entrySide gives, and in
  // through the gap above its row.
  type Entry = { leg: Leg; lanes: LaneRange; inner: string }
  const entries: Entry[] = []
  for (const leg of legs) {
    const g = arranged.grid.get(leg.lower)
    if (!g || g.row === 0) continue
    const box = arranged.containers.get(g.container)!
    const lanes = entrySide(box, g.col) === 'left' ? box.laneLeft : box.laneRight
    entries.push({ leg, lanes, inner: `${g.container}|${g.row}` })
  }
  const share = <T>(list: T[], key: (t: T) => string, order: (a: T, b: T) => number) => {
    const groups = new Map<string, T[]>()
    for (const t of list) groups.set(key(t), [...(groups.get(key(t)) ?? []), t])
    const out = new Map<T, [number, number]>()
    for (const group of groups.values()) [...group].sort(order).forEach((t, i) => out.set(t, [i, group.length]))
    return out
  }
  const byLower = (a: Entry, b: Entry) => pos(a.leg.lower).x - pos(b.leg.lower).x || (a.leg.link.id < b.leg.link.id ? -1 : 1)
  const sideSlot = share(entries, (e) => String(Math.round(e.lanes.lo)), byLower)
  const innerSlot = share(entries, (e) => e.inner, byLower)
  const entryOf = new Map(entries.map((e) => [e.leg.link.id, e]))
  // Where each leg reaches the gap between the rows, from below.
  const lowerPath = (leg: Leg): Point[] => {
    const end = { x: lowerPort.get(leg.link.id)!, y: pos(leg.lower).y - H / 2 }
    const entry = entryOf.get(leg.link.id)
    if (!entry) return [end]
    const [gi, gn] = sideSlot.get(entry)!
    const gx = spread(entry.lanes.lo, entry.lanes.hi, gi, gn)
    const innerTop = end.y - ROWS.innerGapY
    const [ii, inn] = innerSlot.get(entry)!
    const iy = lane(innerTop, end.y, ii, inn)
    return [end, { x: end.x, y: iy }, { x: gx, y: iy }]
  }
  const lower = new Map(legs.map((leg) => [leg.link.id, lowerPath(leg)]))
  // Upper ports in the order the links reach the gap between rows: a link
  // that comes down a strip beside a container counts where that strip is.
  const upperPort = ports('upper', (leg) => lower.get(leg.link.id)!.at(-1)!.x)
  // One lane per link in the gap below its upper row.
  const gapOf = (leg: Leg) => arranged.rowOf.get(leg.upper)!
  const lanes = share(
    legs,
    (leg) => String(gapOf(leg)),
    (a, b) => upperPort.get(a.link.id)! - upperPort.get(b.link.id)! || (a.link.id < b.link.id ? -1 : 1),
  )
  const routes = new Map<string, Point[]>()
  for (const leg of legs) {
    const row = gapOf(leg)
    const gapTop = arranged.rows[row].bottom
    const gapBottom = arranged.rows[row + 1]?.top ?? gapTop + ROWS.gapY
    const [i, n] = lanes.get(leg)!
    const y = spread(gapTop + ROWS.clear, gapBottom - ROWS.margin, i, n)
    const ux = upperPort.get(leg.link.id)!
    const up = lower.get(leg.link.id)!
    const last = up[up.length - 1]
    const path = [{ x: ux, y: pos(leg.upper).y + H / 2 }, { x: ux, y }, { x: last.x, y }, ...[...up].reverse()]
    routes.set(leg.link.id, leg.upper === leg.link.source ? path : path.reverse())
  }
  return routes
}

type Segment = { link: string; x1: number; y1: number; x2: number; y2: number }

function segmentsOf(routes: Map<string, Point[]>): Segment[] {
  const out: Segment[] = []
  for (const [link, points] of routes) {
    for (let i = 1; i < points.length; i++) {
      const [a, b] = [points[i - 1], points[i]]
      if (Math.abs(a.x - b.x) < 0.01 && Math.abs(a.y - b.y) < 0.01) continue
      out.push({ link, x1: a.x, y1: a.y, x2: b.x, y2: b.y })
    }
  }
  return out
}

// Pairs of links that share a stretch of line (collinear segments that
// overlap by more than half a pixel). Empty when no two links run together.
export function overlappingSegments(routes: Map<string, Point[]>): string[] {
  const segments = segmentsOf(routes)
  const found: string[] = []
  const overlap = (a1: number, a2: number, b1: number, b2: number) =>
    Math.min(Math.max(a1, a2), Math.max(b1, b2)) - Math.max(Math.min(a1, a2), Math.min(b1, b2))
  for (let i = 0; i < segments.length; i++) {
    for (let j = i + 1; j < segments.length; j++) {
      const [a, b] = [segments[i], segments[j]]
      if (a.link === b.link) continue
      const vertical = (s: Segment) => Math.abs(s.x1 - s.x2) < 0.01
      const horizontal = (s: Segment) => Math.abs(s.y1 - s.y2) < 0.01
      if (vertical(a) && vertical(b) && Math.abs(a.x1 - b.x1) < 0.5 && overlap(a.y1, a.y2, b.y1, b.y2) > 0.5) {
        found.push(`${a.link} ~ ${b.link}`)
      } else if (horizontal(a) && horizontal(b) && Math.abs(a.y1 - b.y1) < 0.5 && overlap(a.x1, a.x2, b.x1, b.x2) > 0.5) {
        found.push(`${a.link} ~ ${b.link}`)
      }
    }
  }
  return [...new Set(found)].sort()
}

// A route as Cytoscape style values: `segments` points as weights and
// distances along the line between the two node centres ("node-position"),
// and the ends as manual endpoints relative to each node's centre.
export function segmentStyle(route: Point[], source: Point, target: Point) {
  const vx = target.x - source.x
  const vy = target.y - source.y
  const length2 = vx * vx + vy * vy || 1
  const length = Math.sqrt(length2)
  const inner = route.slice(1, -1)
  const round = (n: number) => Math.round(n * 1000) / 1000
  const weights = inner.map((p) => round(((p.x - source.x) * vx + (p.y - source.y) * vy) / length2))
  const distances = inner.map((p) => round(((p.x - source.x) * -vy + (p.y - source.y) * vx) / length))
  const [first, last] = [route[0], route[route.length - 1]]
  return {
    segW: weights.join(' '),
    segD: distances.join(' '),
    srcEnd: `${round(first.x - source.x)}px ${round(first.y - source.y)}px`,
    tgtEnd: `${round(last.x - target.x)}px ${round(last.y - target.y)}px`,
  }
}
