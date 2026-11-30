/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// From the API's plain topology to map elements (add-topology-view D8). Pure:
// no Cytoscape import, so the map library only ever sees what this returns,
// and the table uses the same visibility rules.
//
// - Groups are collapsed unless their id is in `expanded`: the members are
//   hidden, a group node shows the kind and the count, and the links of the
//   members become one link from the device to the group.
// - With `hideStale`, stale nodes, links and groups are left out, together
//   with the links whose end is left out.
import type { TFunction } from 'i18next'

import type { Topology, TopologyGroup, TopologyLink, TopologyNode } from '../api'

export type ElementOptions = { hideStale: boolean; expanded: ReadonlySet<string> }

export type MapNode = {
  group: 'nodes'
  data: { id: string; label: string; kind: string; ref: string }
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
  links: TopologyLink[]
  // Where each visible end lands: the node itself, or its collapsed group.
  landing: (nodeId: string) => string
}

export function visible(topology: Topology, { hideStale, expanded }: ElementOptions): Visible {
  const collapsed = topology.groups.filter((g) => !expanded.has(g.id) && !(hideStale && g.stale))
  const groupOf = new Map<string, string>()
  for (const g of collapsed) for (const member of g.members) groupOf.set(member, g.id)
  const shown = topology.nodes.filter((n) => !groupOf.has(n.id) && !(hideStale && n.stale))
  const present = new Set([...shown.map((n) => n.id), ...collapsed.map((g) => g.id)])
  const landing = (nodeId: string) => groupOf.get(nodeId) ?? nodeId
  const links = topology.links.filter(
    (l) => !(hideStale && l.stale) && l.ends.every((e) => present.has(landing(e.node))),
  )
  return { nodes: shown, groups: collapsed, links, landing }
}

export function nodeLabel(node: TopologyNode, t: TFunction): string {
  if (node.kind === 'ambiguous') return t('topology.ambiguous_label', { name: node.name ?? '?' })
  const name = node.name ?? (node.device_id !== null ? t('device.title', { id: node.device_id }) : node.id)
  return node.isolated ? `${name}\n${t('topology.isolated')}` : name
}

export function groupLabel(group: TopologyGroup, t: TFunction): string {
  return t('topology.group_label', { kind: t(`topology.kind.${group.kind}`), count: group.members.length })
}

export function toElements(topology: Topology, options: ElementOptions, t: TFunction): (MapNode | MapEdge)[] {
  const { nodes, groups, links, landing } = visible(topology, options)
  const out: (MapNode | MapEdge)[] = []
  for (const node of nodes) {
    const classes = [node.kind, node.isolated ? 'isolated' : '', node.stale ? 'stale' : ''].filter(Boolean)
    out.push({
      group: 'nodes',
      data: { id: node.id, label: nodeLabel(node, t), kind: node.kind, ref: node.id },
      classes: classes.join(' '),
    })
  }
  for (const group of groups) {
    out.push({
      group: 'nodes',
      data: { id: group.id, label: groupLabel(group, t), kind: 'group', ref: group.id },
      classes: ['group', group.stale ? 'stale' : ''].filter(Boolean).join(' '),
    })
  }
  const groupEdges = new Map<string, MapEdge>()
  for (const link of links) {
    const [source, target] = link.ends.map((e) => landing(e.node))
    const linkClass = link.class === 'confirmed' ? 'confirmed' : 'one-sided'
    const classes = [linkClass, link.mutual_ports_disagree ? 'disagree' : '', link.stale ? 'stale' : '']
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
    out.push({
      group: 'edges',
      data: { id: link.id, source, target, ref: link.id },
      classes: classes.filter(Boolean).join(' '),
    })
  }
  return [...out, ...groupEdges.values()]
}
