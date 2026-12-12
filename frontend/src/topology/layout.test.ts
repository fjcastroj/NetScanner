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
import cytoscape from 'cytoscape'
import { describe, expect, it } from 'vitest'

import type { Topology, TopologyLink, TopologyNode } from '../api'
import { createI18n } from '../i18n'
import { CARD, layoutOptions, sameRowArc, toElements } from './elements'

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

function phones(device: number): TopologyNode[] {
  return [2, 3, 4, 5].map((i) => unmanaged(`lldp:${device}:02:00:00:aa:07:0${i}`, `lab-ph-${device}${i}`, `group:${device}:telephone`))
}

// The lab: lab-sw-01 reports lab-sw-03 (confirmed), lab-sw-02, lab-dev-01 and
// lab-ap-01; lab-sw-03 reports lab-ap-01 too. `withPhones` lists the switches
// that report a group of four phones.
function lab(withPhones: number[]): Topology {
  const nodes = [
    managed(1, 'lab-dev-01'), managed(2, 'lab-sw-01'), managed(3, 'lab-sw-02'), managed(4, 'lab-sw-03'),
    unmanaged('lldp:4:02:00:00:aa:03:00', 'lab-ap-01'), ...withPhones.flatMap(phones),
  ]
  const links = [
    link('link:7+31', 'device:2', 'device:4', 'confirmed'), link('link:2', 'device:2', 'device:3'),
    link('link:3', 'device:2', 'device:1'), link('link:5', 'device:2', 'lldp:4:02:00:00:aa:03:00'),
    link('link:6', 'device:4', 'lldp:4:02:00:00:aa:03:00'),
    ...withPhones.flatMap((d) => phones(d).map((p, i) => link(`link:${d}${i}`, `device:${d}`, p.id))),
  ]
  return {
    generated_at: T, stale_after_seconds: 604800, max_elements: 5000, nodes, links,
    counts: { nodes: nodes.length, links: links.length, groups: withPhones.length },
    groups: withPhones.map((d) => ({ id: `group:${d}:telephone`, device_id: d, kind: 'telephone', members: phones(d).map((p) => p.id), stale: false })),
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
  return { cards, containers, edges }
}

const overlap = (a: Box, b: Box) => a.x1 < b.x2 && b.x1 < a.x2 && a.y1 < b.y2 && b.y1 < a.y2

const CASES: [string, Topology, string[]][] = [
  ['the lab with its phone group collapsed', lab([4]), []],
  ['the lab with its phone group expanded', lab([4]), ['group:4:telephone']],
  ['two expanded phone groups', lab([3, 4]), ['group:3:telephone', 'group:4:telephone']],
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

      it('turns the links between rows in the gap between the rows (second hypothesis)', () => {
        for (const { id, source, target } of drawn.edges) {
          if (sameRowArc(source, target) !== null) continue
          const turn = (source.y + target.y) / 2 // taxi-turn 50%
          const crossed = [...drawn.cards].filter(([, b]) => b.y1 < turn && turn < b.y2).map(([card]) => card)
          expect(crossed, id).toEqual([])
        }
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
