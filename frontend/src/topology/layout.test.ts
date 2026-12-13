/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// The map layout with the real Cytoscape, headless (refresh-ui-style D8 and
// its two hypotheses). Lab-like topologies only: the four lab devices, the
// access point reported by two switches, and groups of four phones.
// - Stability: the same topology, in any API order, gives the same positions.
// - First hypothesis: expanded groups never overlap other cards or other
//   containers, and their members sit together.
// - Second hypothesis: links between rows turn in the gap between rows, and a
//   link between two nodes of the same row is an arc that clears every card
//   between its ends.
// - Lab review: rows are compact and an expanded group is a grid, so labels
//   stay legible when the map is fitted; no two links share a stretch of line
//   (dashed lines drawn over each other looked solid), and no routed link
//   crosses a card.
import cytoscape from 'cytoscape'
import { describe, expect, it } from 'vitest'

import type { Topology, TopologyLink, TopologyNode } from '../api'
import { createI18n } from '../i18n'
import {
  arrangeRows,
  CARD,
  layoutOptions,
  overlappingSegments,
  routeLinks,
  sameRowArc,
  segmentStyle,
  toElements,
  type Point,
} from './elements'
import { LABEL_FONT, mapStyle, type Theme } from './style'

const T = '2026-11-30T09:00:00+00:00'

function managed(id: number, name: string): TopologyNode {
  return {
    id: `device:${id}`, kind: 'managed', device_id: id, name, names: [], management_address: null, role: null,
    stale: false, last_seen_at: T, isolated: false, neighbor_tables: {}, identity: null, candidates: [],
    entry_ids: [], self_reports: [], group: null,
  }
}

function unmanaged(id: string, name: string, group: string | null = null): TopologyNode {
  return { ...managed(0, name), id, kind: 'unmanaged', device_id: null, role: group ? 'telephone' : 'wlan_access_point', group }
}

function link(id: string, a: string, b: string, cls: 'confirmed' | 'one_sided' = 'one_sided'): TopologyLink {
  const end = (node: string) => ({
    node, interface_id: null, if_name: null, port_id: 'p1', port_subtype: '5', local_port_num: null, local_failure: null,
  })
  return {
    id, class: cls, ends: [end(a), end(b)], entries: [], identity: [], methods: [], mutual_ports_disagree: false,
    stale: false, origin: 'observed',
  }
}

function phones(device: number, count = 4): TopologyNode[] {
  return Array.from({ length: count }, (_, k) =>
    unmanaged(`lldp:${device}:02:00:00:aa:07:${String(k + 2).padStart(2, '0')}`, `lab-ph-${device}${k + 2}`, `group:${device}:telephone`),
  )
}

// The lab: lab-sw-01 reports lab-sw-03 (confirmed), lab-sw-02, lab-dev-01 and
// lab-ap-01; lab-sw-03 reports lab-ap-01 too. `withPhones` lists the switches
// that report a group of four phones.
function lab(withPhones: number[], count = 4): Topology {
  const nodes = [
    managed(1, 'lab-dev-01'), managed(2, 'lab-sw-01'), managed(3, 'lab-sw-02'), managed(4, 'lab-sw-03'),
    unmanaged('lldp:4:02:00:00:aa:03:00', 'lab-ap-01'), ...withPhones.flatMap((d) => phones(d, count)),
  ]
  const links = [
    link('link:7+31', 'device:2', 'device:4', 'confirmed'), link('link:2', 'device:2', 'device:3'),
    link('link:3', 'device:2', 'device:1'), link('link:5', 'device:2', 'lldp:4:02:00:00:aa:03:00'),
    link('link:6', 'device:4', 'lldp:4:02:00:00:aa:03:00'),
    ...withPhones.flatMap((d) => phones(d, count).map((p, i) => link(`link:${d}${i}`, `device:${d}`, p.id))),
  ]
  return {
    generated_at: T, stale_after_seconds: 604800, max_elements: 5000, nodes, links,
    counts: { nodes: nodes.length, links: links.length, groups: withPhones.length },
    groups: withPhones.map((d) => ({ id: `group:${d}:telephone`, device_id: d, kind: 'telephone', members: phones(d, count).map((p) => p.id), stale: false })),
  }
}

type Box = { x1: number; x2: number; y1: number; y2: number }

function draw(topology: Topology, expanded: string[]) {
  const elements = toElements(topology, { hideStale: false, expanded: new Set(expanded) }, createI18n().t)
  const cy = cytoscape({
    headless: true,
    styleEnabled: true,
    elements: elements as never,
    style: [
      { selector: 'node', style: { width: CARD.width, height: CARD.height } },
      { selector: ':parent', style: { padding: 14 } },
    ] as never,
  })
  cy.layout(layoutOptions(elements) as never).run()
  // The same steps as the page (TopologyPage, arrange): rows placed again, then routes.
  const links = cy.edges().map((e) => ({ id: e.id(), source: e.source().id(), target: e.target().id() }))
  const arranged = arrangeRows(
    cy.nodes().filter((n) => n.isChildless()).map((n: cytoscape.NodeSingular) => ({ id: n.id(), ...n.position(), ...(n.data('parent') ? { parent: n.data('parent') } : {}) })),
    links,
  )
  cy.batch(() => arranged.positions.forEach((p, id) => (cy.getElementById(id) as cytoscape.NodeSingular).position({ ...p })))
  const routes = routeLinks(arranged, links)
  const cards = new Map<string, Box>()
  cy.nodes().forEach((n) => {
    if (!n.isChildless()) return
    const { x, y } = n.position()
    cards.set(n.id(), { x1: x - CARD.width / 2, x2: x + CARD.width / 2, y1: y - CARD.height / 2, y2: y + CARD.height / 2 })
  })
  const containers = new Map<string, { box: Box; members: string[] }>()
  cy.nodes(':parent').forEach((p) => {
    const b = p.boundingBox({ includeLabels: false })
    containers.set(p.id(), { box: { x1: b.x1, x2: b.x2, y1: b.y1, y2: b.y2 }, members: p.children().map((c) => c.id()) })
  })
  const edges = cy.edges().map((e) => ({ id: e.id(), source: { ...e.source().position() }, target: { ...e.target().position() } }))
  const all = cy.elements().boundingBox({ includeLabels: false })
  return { cards, containers, edges, routes, bounds: { w: all.w, h: all.h } }
}

// The map at 1440 px is about 800 x 560 px (page minus navigation, padding
// and panel; .topology-map). With two groups of eight expanded, the browser
// drew labels at 9.1 px where this estimate gives 9.14 px: the check keeps
// 1 % of room.
const MAP_VIEW = { w: 792, h: 554 }
const labelPx = (bounds: { w: number; h: number }) => LABEL_FONT * Math.min(MAP_VIEW.w / bounds.w, MAP_VIEW.h / bounds.h, 1)

const overlap = (a: Box, b: Box) => a.x1 < b.x2 && b.x1 < a.x2 && a.y1 < b.y2 && b.y1 < a.y2

const CASES: [string, Topology, string[]][] = [
  ['the lab with its phone group collapsed', lab([4]), []],
  ['the lab with its phone group expanded', lab([4]), ['group:4:telephone']],
  ['two expanded phone groups', lab([3, 4]), ['group:3:telephone', 'group:4:telephone']],
  ['an expanded group of eight phones', lab([4], 8), ['group:4:telephone']],
  ['two expanded groups of eight phones', lab([3, 4], 8), ['group:3:telephone', 'group:4:telephone']],
]

describe('map layout with the real Cytoscape', () => {
  for (const [name, topology, expanded] of CASES) {
    describe(name, () => {
      const drawn = draw(topology, expanded)

      it('gives the same positions on two loads, whatever the API order', () => {
        const again = draw(topology, expanded)
        const shuffled = draw({ ...topology, nodes: [...topology.nodes].reverse(), links: [...topology.links].reverse() }, expanded)
        expect([...again.cards]).toEqual([...drawn.cards])
        expect([...shuffled.cards]).toEqual([...drawn.cards])
      })

      it('puts the managed devices on the first row', () => {
        const rows = [...new Set([...drawn.cards.values()].map((b) => b.y1))].sort((a, b) => a - b)
        for (const id of ['device:1', 'device:2', 'device:3', 'device:4']) expect(drawn.cards.get(id)?.y1).toBe(rows[0])
      })

      it('orders the second row by the managed device each neighbour hangs from', () => {
        // lab-ap-01 hangs from lab-sw-01 (device:2), the phones from their own
        // switch, so lab-ap-01 comes first, then the phones of lab-sw-02, then
        // those of lab-sw-03 (or its collapsed group).
        const x = (id: string) => drawn.cards.get(id)?.x1 ?? Number.NaN
        const ap = x('lldp:4:02:00:00:aa:03:00')
        const of = (device: number) =>
          expanded.includes(`group:${device}:telephone`) ? phones(device).map((p) => x(p.id)) : drawn.cards.has(`group:${device}:telephone`) ? [x(`group:${device}:telephone`)] : []
        const [sw02, sw03] = [of(3), of(4)]
        for (const phone of [...sw02, ...sw03]) expect(phone).toBeGreaterThan(ap)
        for (const a of sw02) for (const b of sw03) expect(a).toBeLessThan(b)
        expect(sw03.length).toBeGreaterThan(0)
      })

      it('never overlaps two cards (first hypothesis)', () => {
        const boxes = [...drawn.cards]
        const found = boxes.flatMap(([a, ba], i) => boxes.slice(i + 1).filter(([, bb]) => overlap(ba, bb)).map(([b]) => `${a} ~ ${b}`))
        expect(found).toEqual([])
      })

      it('keeps every container clear of other cards and other containers, with its members together (first hypothesis)', () => {
        const found: string[] = []
        for (const [id, { box, members }] of drawn.containers) {
          for (const [card, cardBox] of drawn.cards) if (!members.includes(card) && overlap(box, cardBox)) found.push(`${id} ~ ${card}`)
          for (const [other, { box: otherBox }] of drawn.containers) if (other > id && overlap(box, otherBox)) found.push(`${id} ~ ${other}`)
          // Members together: no other card lies between the first and the last member.
          const xs = members.map((m) => drawn.cards.get(m)!.x1)
          const [lo, hi] = [Math.min(...xs), Math.max(...xs)]
          const row = drawn.cards.get(members[0])!.y1
          for (const [card, b] of drawn.cards) if (!members.includes(card) && b.y1 === row && b.x1 > lo && b.x1 < hi) found.push(`${card} inside ${id}`)
        }
        expect(found).toEqual([])
      })

      it('routes every link between rows, with right angles, from border to border', () => {
        for (const { id, source, target } of drawn.edges) {
          if (sameRowArc(source, target) !== null) continue
          const route = drawn.routes.get(id)
          expect(route, id).toBeDefined()
          for (let i = 1; i < route!.length; i++) {
            const [a, b] = [route![i - 1], route![i]]
            expect(Math.abs(a.x - b.x) < 0.01 || Math.abs(a.y - b.y) < 0.01, `${id} segment ${i}`).toBe(true)
          }
          const sourceTop = source.y - CARD.height / 2
          expect([sourceTop, source.y + CARD.height / 2], id).toContainEqual(route![0].y)
          expect([target.y - CARD.height / 2, target.y + CARD.height / 2], id).toContainEqual(route![route!.length - 1].y)
        }
      })

      it('never lets two links share a stretch of line', () => {
        expect(overlappingSegments(drawn.routes)).toEqual([])
      })

      it('keeps parallel stretches of different links apart, so dashed lines stay apart', () => {
        const close: string[] = []
        const segs = [...drawn.routes].flatMap(([id, r]) => r.slice(1).map((b, i) => ({ id, a: r[i], b })))
        const span = (p: number, q: number) => [Math.min(p, q), Math.max(p, q)]
        for (const s of segs) {
          for (const t of segs) {
            if (s.id >= t.id) continue
            const vertical = s.a.x === s.b.x && t.a.x === t.b.x
            const horizontal = s.a.y === s.b.y && t.a.y === t.b.y
            if (!vertical && !horizontal) continue
            const [s1, s2] = vertical ? span(s.a.y, s.b.y) : span(s.a.x, s.b.x)
            const [t1, t2] = vertical ? span(t.a.y, t.b.y) : span(t.a.x, t.b.x)
            const apart = vertical ? Math.abs(s.a.x - t.a.x) : Math.abs(s.a.y - t.a.y)
            if (Math.min(s2, t2) - Math.max(s1, t1) > 0.5 && apart < 8) close.push(`${s.id} ~ ${t.id}: ${apart.toFixed(1)}`)
          }
        }
        expect(close).toEqual([])
      })

      it('keeps routes about 24 px clear of the border of an expanded group', () => {
        const near: string[] = []
        for (const [id, route] of drawn.routes) {
          for (let i = 1; i < route.length; i++) {
            const [a, b] = [route[i - 1], route[i]]
            for (const [container, { box }] of drawn.containers) {
              if (a.x === b.x && Math.max(a.y, b.y) > box.y1 && Math.min(a.y, b.y) < box.y2) {
                // A stretch running down beside the container.
                const gap = a.x < box.x1 ? box.x1 - a.x : a.x > box.x2 ? a.x - box.x2 : Infinity
                if (gap < 23.5) near.push(`${id} beside ${container}: ${gap.toFixed(1)}`)
              }
              if (a.y === b.y && a.y < box.y1 && Math.max(a.x, b.x) > box.x1 && Math.min(a.x, b.x) < box.x2) {
                // A lane running across above the container.
                if (box.y1 - a.y < 23.5) near.push(`${id} above ${container}: ${(box.y1 - a.y).toFixed(1)}`)
              }
            }
          }
        }
        expect(near).toEqual([])
      })

      it('never runs a routed link through a card', () => {
        const crossed: string[] = []
        for (const [id, route] of drawn.routes) {
          for (let i = 1; i < route.length; i++) {
            const [a, b] = [route[i - 1], route[i]]
            const seg = { x1: Math.min(a.x, b.x), x2: Math.max(a.x, b.x), y1: Math.min(a.y, b.y), y2: Math.max(a.y, b.y) }
            for (const [card, box] of drawn.cards) {
              const inside = seg.x1 < box.x2 - 0.5 && box.x1 + 0.5 < seg.x2 + (seg.x1 === seg.x2 ? 1 : 0) && seg.y1 < box.y2 - 0.5 && box.y1 + 0.5 < seg.y2 + (seg.y1 === seg.y2 ? 1 : 0)
              if (inside) crossed.push(`${id} through ${card}`)
            }
          }
        }
        expect(crossed).toEqual([])
      })

      it('keeps the labels legible when the map is fitted at 1440 px', () => {
        expect(labelPx(drawn.bounds)).toBeGreaterThanOrEqual(9)
      })

      it('draws links between nodes of the same row as arcs that clear the cards between their ends (second hypothesis)', () => {
        const sameRow = drawn.edges.filter(({ source, target }) => sameRowArc(source, target) !== null)
        expect(sameRow.map((e) => e.id).sort()).toEqual(['link:2', 'link:3', 'link:7+31'])
        for (const { id, source, target } of sameRow) {
          const arc = sameRowArc(source, target)!
          // One control point at the middle: the curve peaks at half its distance.
          const peak = Math.abs(arc) / 2
          const [lo, hi] = [Math.min(source.x, target.x), Math.max(source.x, target.x)]
          const between = [...drawn.cards].filter(([, b]) => b.y1 === source.y - CARD.height / 2 && b.x2 > lo + CARD.width / 2 && b.x1 < hi - CARD.width / 2)
          if (between.length > 0) expect(peak, id).toBeGreaterThan(CARD.height / 2 + 8)
        }
      })
    })
  }
})

describe('routes and checks', () => {
  it('finds links that share a stretch, and only those', () => {
    const routes = new Map<string, Point[]>([
      ['a', [{ x: 0, y: 0 }, { x: 0, y: 50 }, { x: 100, y: 50 }]],
      ['b', [{ x: 0, y: 20 }, { x: 0, y: 80 }]], // runs down the first leg of a
      ['c', [{ x: 50, y: 0 }, { x: 50, y: 100 }]], // crosses a at one point
      ['d', [{ x: 120, y: 50 }, { x: 200, y: 50 }]], // same line as a, apart from it
    ])
    expect(overlappingSegments(routes)).toEqual(['a ~ b'])
  })

  it('gives Cytoscape the same points, as weights and distances along the line between the centres', () => {
    const [source, target] = [{ x: 10, y: 20 }, { x: 300, y: 220 }]
    const route = [{ x: 30, y: 49 }, { x: 30, y: 120 }, { x: 280, y: 120 }, { x: 280, y: 191 }]
    const style = segmentStyle(route, source, target)
    expect(style.srcEnd).toBe('20px 29px')
    expect(style.tgtEnd).toBe('-20px -29px')
    // Cytoscape (segments, edge-distances: node-position): point = S + w·(T − S) + d·n,
    // with n = (−dy, dx) / length.
    const [ws, ds] = [style.segW.split(' ').map(Number), style.segD.split(' ').map(Number)]
    const [vx, vy] = [target.x - source.x, target.y - source.y]
    const length = Math.hypot(vx, vy)
    const back = ws.map((w, i) => ({ x: source.x + w * vx - (ds[i] * vy) / length, y: source.y + w * vy + (ds[i] * vx) / length }))
    back.forEach((p, i) => {
      expect(p.x).toBeCloseTo(route[i + 1].x, 1)
      expect(p.y).toBeCloseTo(route[i + 1].y, 1)
    })
  })

  it('lets the real Cytoscape read the routed style of a link', () => {
    const theme = Object.fromEntries(
      ['surface', 'surface-2', 'text', 'muted', 'border-strong', 'accent', 'ok', 'warn', 'error', 'netflow'].map((k) => [k, '#336699']),
    ) as Theme
    const cy = cytoscape({
      headless: true,
      styleEnabled: true,
      elements: [
        { data: { id: 'a' }, position: { x: 0, y: 0 } },
        { data: { id: 'b' }, position: { x: 200, y: 200 } },
        { data: { id: 'e', source: 'a', target: 'b', segW: '0.25 0.75', segD: '10 -10', srcEnd: '20px 29px', tgtEnd: '-20px -29px' }, classes: 'routed' },
      ],
      style: mapStyle(theme) as never,
    })
    // pstyle (the parsed style value) is public in Cytoscape but not in its types.
    const edge = cy.getElementById('e') as unknown as { pstyle: (name: string) => { value: unknown; pfValue: unknown } }
    expect(edge.pstyle('curve-style').value).toBe('segments')
    expect(edge.pstyle('segment-weights').pfValue).toEqual([0.25, 0.75])
    expect(edge.pstyle('segment-distances').pfValue).toEqual([10, -10])
    expect(edge.pstyle('source-endpoint').pfValue).toEqual([20, 29])
    expect(edge.pstyle('target-endpoint').pfValue).toEqual([-20, -29])
  })

  it('lays the members of an expanded group out as a grid that suits the shape of the map', () => {
    const arranged = arrangeRows([
      { id: 'sw', x: 0, y: 0 },
      ...Array.from({ length: 8 }, (_, i) => ({ id: `p${i}`, x: i * 200, y: 200, parent: 'c' })),
    ])
    const box = arranged.containers.get('c')!
    expect([box.cols, box.rows]).toEqual([3, 3])
    const rows = new Set([...arranged.positions].filter(([id]) => id.startsWith('p')).map(([, p]) => p.y))
    expect(rows.size).toBe(3)
  })
})
