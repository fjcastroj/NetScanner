/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Topology page (RF-21; add-topology-view D8, refresh-ui-style D8, web-ui
// spec). The map is drawn by Cytoscape.js, loaded on this page only (its own
// chunk), from the elements of `toElements`, with the built-in breadthfirst
// layout and fixed options, so the same topology lands in the same places.
// Everything the map shows is also in the tables below it, which are the
// keyboard and screen-reader way through the page: selecting a row opens the
// same detail panel as selecting on the map. Vendors of managed nodes come
// from the existing device list; without it the map has no vendors.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'

import {
  api,
  ApiError,
  type DeviceSummary,
  type Page,
  type Topology,
  type TopologyGroup,
  type TopologyLink,
  type TopologyNode,
} from '../api'
import { Icon } from '../icons'
import { formatTime } from '../Provenance'
import {
  arrangeRows,
  groupLabel,
  layoutOptions,
  nodeLabel,
  routeLinks,
  sameRowArc,
  segmentStyle,
  toElements,
  vendorOf,
  visible,
  type VendorMark,
  type Vendors,
} from '../topology/elements'
import { LABEL_FONT, mapStyle, readTheme } from '../topology/style'
import { TableScroll } from '../TableScroll'

type Cy = {
  destroy: () => void
  on: {
    (event: string, selector: string, handler: (e: { target: { data: (k: string) => string } }) => void): void
    (event: string, handler: () => void): void
  }
  $: (selector: string) => { unselect: () => void }
  getElementById: (id: string) => { select: () => void; empty?: () => boolean; position: (p: CyPosition) => void }
  fit: () => void
  zoom: (level?: number) => number
  layout: (options: unknown) => { run: () => void }
  style: (style: unknown) => void
  edges: () => CyEdge[]
  nodes: () => CyNode[]
  batch: (fn: () => void) => void
}

type CyPosition = { x: number; y: number }
type CyNode = {
  id: () => string
  isChildless: () => boolean
  position: () => CyPosition
  renderedBoundingBox: () => { x1: number; y1: number; x2: number; y2: number }
  data: (key: string) => string | undefined
}
type CyEdge = {
  id: () => string
  source: () => { id: () => string; position: () => CyPosition }
  target: () => { id: () => string; position: () => CyPosition }
  data: (key: string, value: number | string) => void
  addClass: (name: string) => void
  removeClass: (name: string) => void
}

// After each layout run (design D8): every row is placed again, compactly, with
// the members of an expanded group as a grid inside their container; links
// between rows get their own routed path, and links between two nodes of the
// same row become arcs over the row.
function arrange(instance: Cy) {
  const placed = instance
    .nodes()
    .filter((n) => n.isChildless())
    .map((n) => ({ id: n.id(), ...n.position(), ...(n.data('parent') ? { parent: n.data('parent') } : {}) }))
  const edges = instance.edges()
  const links = edges.map((e) => ({ id: e.id(), source: e.source().id(), target: e.target().id() }))
  const arranged = arrangeRows(placed, links)
  instance.batch(() => {
    for (const [id, p] of arranged.positions) instance.getElementById(id).position({ ...p })
  })
  const routes = routeLinks(arranged, links)
  for (const edge of edges) {
    const route = routes.get(edge.id())
    const arc = sameRowArc(edge.source().position(), edge.target().position())
    edge.removeClass('same-row')
    edge.removeClass('routed')
    if (route) {
      const style = segmentStyle(route, edge.source().position(), edge.target().position())
      for (const [key, value] of Object.entries(style)) edge.data(key, value)
      edge.addClass('routed')
    } else if (arc !== null) {
      edge.data('arc', arc)
      edge.addClass('same-row')
    }
  }
}

// A dragged node leaves its routed links behind: they go back to plain
// right-angle links until the map is rearranged.
function unroute(instance: Cy) {
  for (const edge of instance.edges()) edge.removeClass('routed')
}

// What the controls of the page can do with the map.
type MapControls = {
  zoom: (level?: number) => number
  fit: () => void
  rearrange: () => void
}

const DEVICE_PAGE = 500

// Every device of the inventory, page by page until the total, keyed by id,
// keeping only a known vendor with its origin.
export async function loadVendors(): Promise<Map<number, VendorMark>> {
  const vendors = new Map<number, VendorMark>()
  let offset = 0
  for (;;) {
    const page = await api.get<Page<DeviceSummary>>(`/api/devices?limit=${DEVICE_PAGE}&offset=${offset}`)
    for (const device of page.items) {
      const vendor = vendorOf(device.vendor)
      if (vendor) vendors.set(device.id, vendor)
    }
    offset += page.items.length
    if (page.items.length === 0 || offset >= page.total) return vendors
  }
}

type Load =
  | { state: 'loading' }
  | { state: 'error' }
  | { state: 'limit'; count: number | null; max: number | null }
  | { state: 'ready'; topology: Topology; vendors: Vendors }

function TopologyMap({
  topology,
  vendors,
  hideStale,
  expanded,
  selected,
  onSelect,
  onReady,
}: {
  topology: Topology
  vendors: Vendors
  hideStale: boolean
  expanded: ReadonlySet<string>
  selected: string | null
  onSelect: (ref: string) => void
  onReady: (controls: MapControls | null) => void
}) {
  const { t } = useTranslation()
  const container = useRef<HTMLDivElement>(null)
  const cy = useRef<Cy | null>(null)
  const elements = useMemo(
    () => toElements(topology, { hideStale, expanded }, t, vendors),
    [topology, hideStale, expanded, t, vendors],
  )

  useEffect(() => {
    let cancelled = false
    void import('cytoscape').then(({ default: cytoscape }) => {
      if (cancelled || !container.current) return
      const layout = layoutOptions(elements)
      const instance = cytoscape({
        container: container.current,
        elements,
        style: mapStyle(readTheme()),
        layout,
        wheelSensitivity: 0.3,
      } as never) as unknown as Cy
      arrange(instance)
      instance.fit()
      // For the walk-through: the size of a card label on screen (its
      // legibility check) and where the first expanded group is drawn, with
      // its label (its screenshot). Sizes and positions only, no names.
      const showSizes = () => {
        const map = container.current
        if (!map) return
        map.dataset.labelPx = (LABEL_FONT * instance.zoom()).toFixed(1)
        const group = instance.nodes().find((n) => !n.isChildless())
        if (group) {
          const b = group.renderedBoundingBox()
          map.dataset.groupBox = [b.x1, b.y1, b.x2, b.y2].map((v) => Math.round(v)).join(' ')
        } else {
          delete map.dataset.groupBox
        }
      }
      showSizes()
      instance.on('zoom pan', showSizes)
      instance.on('tap', 'node, edge', (e) => onSelect(e.target.data('ref')))
      instance.on('drag', 'node', () => unroute(instance))
      cy.current = instance
      onReady({
        zoom: (level?: number) => instance.zoom(level),
        fit: () => instance.fit(),
        rearrange: () => {
          instance.layout(layout).run()
          arrange(instance)
          instance.fit()
        },
      })
    })
    return () => {
      cancelled = true
      cy.current?.destroy()
      cy.current = null
      onReady(null)
    }
  }, [elements, onSelect, onReady])

  // The map's colours follow a change of the system colour scheme.
  useEffect(() => {
    const query = window.matchMedia?.('(prefers-color-scheme: dark)')
    if (!query) return
    const restyle = () => cy.current?.style(mapStyle(readTheme()))
    query.addEventListener('change', restyle)
    return () => query.removeEventListener('change', restyle)
  }, [])

  useEffect(() => {
    if (!cy.current) return
    cy.current.$(':selected').unselect()
    if (selected) cy.current.getElementById(selected).select()
  }, [selected, elements])

  const label = t('topology.map_label', {
    nodes: topology.counts.nodes,
    links: topology.counts.links,
    groups: topology.counts.groups,
  })
  return <div ref={container} className="topology-map" role="img" aria-label={label} data-testid="topology-map" />
}

// The legend is text; the swatches beside it are decorative.
function Legend() {
  const { t } = useTranslation()
  const nodeIcon = { managed: 'devices', unmanaged: 'neighbor', ambiguous: 'ambiguous', group: 'group' } as const
  return (
    <div className="card topology-legend" data-testid="legend">
      <h3>{t('topology.legend')}</h3>
      <h4>{t('topology.legend_nodes')}</h4>
      <ul data-testid="legend-nodes">
        {(['managed', 'unmanaged', 'ambiguous', 'group'] as const).map((kind) => (
          <li key={kind}>
            <span className={`legend-node legend-${kind}`} aria-hidden="true">
              <Icon name={nodeIcon[kind]} />
            </span>{' '}
            {t(`topology.legend_node.${kind}`)}
          </li>
        ))}
        {(['container', 'isolated', 'stale'] as const).map((kind) => (
          <li key={kind}>
            <span className={`legend-node legend-${kind}`} aria-hidden="true" />{' '}
            {t(kind === 'stale' ? 'topology.legend_stale' : `topology.legend_node.${kind}`)}
          </li>
        ))}
      </ul>
      <h4>{t('topology.legend_links')}</h4>
      <ul data-testid="legend-links">
        {(['confirmed', 'one_sided', 'disagree'] as const).map((kind) => (
          <li key={kind}>
            <span className={`legend-line legend-${kind}`} aria-hidden="true" /> {t(`topology.legend_link.${kind}`)}
          </li>
        ))}
        <li data-testid="legend-group-link">
          <span className="legend-line legend-group-link" aria-hidden="true" /> {t('topology.legend_group_link')}
        </li>
        <li data-testid="legend-inferred-end">
          <span className="legend-line legend-inferred-end" aria-hidden="true" /> {t('topology.legend_inferred_end')}
        </li>
      </ul>
    </div>
  )
}

function nodeName(topology: Topology, id: string, t: TFunction): string {
  const node = topology.nodes.find((n) => n.id === id)
  if (node) return nodeLabel({ ...node, isolated: false }, t)
  const group = topology.groups.find((g) => g.id === id)
  return group ? groupLabel(group, t) : id
}

function endText(topology: Topology, end: TopologyLink['ends'][number], t: TFunction): string {
  const port = end.if_name ?? end.port_id ?? (end.local_port_num !== null ? `#${end.local_port_num}` : '—')
  return `${nodeName(topology, end.node, t)} · ${port}`
}

function methodNames(methods: { method: string }[], t: TFunction): string {
  return methods.length ? methods.map((m) => t(`topology.method.${m.method}`, { defaultValue: m.method })).join(' + ') : '—'
}

function ManagedPanel({ node }: { node: TopologyNode }) {
  const { t } = useTranslation()
  return (
    <>
      <p>
        <Link to={`/devices/${node.device_id}`}>{t('topology.open_device')}</Link>
      </p>
      {node.isolated && (
        <p className="hint" data-testid="isolated-explanation">
          <strong>{t('topology.isolated')}</strong>. {t('topology.isolated_explanation')}
        </p>
      )}
      <dl>
        <dt>{t('topology.management_address')}</dt>
        <dd>{node.management_address ?? '—'}</dd>
        <dt>{t('topology.neighbor_tables')}</dt>
        <dd>
          <ul>
            {Object.entries(node.neighbor_tables).map(([table, outcome]) => (
              <li key={table}>
                {t(`topology.table.${table}`)}:{' '}
                {t(`neighbors.outcome.${outcome ?? 'never'}`, { defaultValue: outcome ?? '—' })}
              </li>
            ))}
          </ul>
        </dd>
      </dl>
    </>
  )
}

function NodePanel({ topology, node }: { topology: Topology; node: TopologyNode }) {
  const { t, i18n } = useTranslation()
  const language = i18n.resolvedLanguage ?? i18n.language
  const links = topology.links.filter((l) => l.ends.some((e) => e.node === node.id))
  return (
    <>
      <h3>{nodeName(topology, node.id, t)}</h3>
      <p>
        {t(`topology.node_kind.${node.kind}`)}
        {node.stale && <span className="badge badge-stale"> {t('provenance.stale_short')}</span>}
      </p>
      {node.kind === 'managed' && <ManagedPanel node={node} />}
      {node.kind === 'unmanaged' && (
        <dl>
          <dt>{t('topology.role')}</dt>
          <dd>{t(`topology.kind.${node.role ?? 'unknown'}`)}</dd>
          <dt>{t('topology.names')}</dt>
          <dd>{node.names.join(', ') || '—'}</dd>
          <dt>{t('topology.identity')}</dt>
          <dd>
            {node.identity ? (
              <>
                <span className="badge badge-inferred">{t('provenance.inferred')}</span>{' '}
                {t(`topology.method.${node.identity.method}`)}
              </>
            ) : (
              t('topology.single_report')
            )}
          </dd>
          <dt>{t('provenance.seen_at')}</dt>
          <dd>{formatTime(node.last_seen_at, language)}</dd>
        </dl>
      )}
      {node.kind === 'ambiguous' && (
        <>
          <p className="warning">{t('topology.ambiguous_explanation')}</p>
          <ul>
            {node.candidates.map((c) => (
              <li key={c.device_id}>
                <Link to={`/devices/${c.device_id}`}>{c.name ?? t('device.title', { id: c.device_id })}</Link>{' '}
                <span className="muted">{methodNames(c.methods, t)}</span>
              </li>
            ))}
          </ul>
        </>
      )}
      <h4>{t('topology.links_of_node', { count: links.length })}</h4>
      <ul>
        {links.map((l) => (
          <li key={l.id}>
            {t(`topology.link_class.${l.class}`)}: {endText(topology, l.ends[0], t)} — {endText(topology, l.ends[1], t)}
          </li>
        ))}
      </ul>
    </>
  )
}

function LinkPanel({ topology, link }: { topology: Topology; link: TopologyLink }) {
  const { t, i18n } = useTranslation()
  const language = i18n.resolvedLanguage ?? i18n.language
  return (
    <>
      <h3>{t(`topology.link_class.${link.class}`)}</h3>
      <p>
        {endText(topology, link.ends[0], t)} — {endText(topology, link.ends[1], t)}
      </p>
      {link.mutual_ports_disagree && <p className="warning">{t('topology.disagree_explanation')}</p>}
      <dl>
        <dt>{t('topology.adjacency')}</dt>
        <dd>
          <span className="badge badge-observed">{t('provenance.observed')}</span> {t('topology.adjacency_explanation')}
        </dd>
        {link.methods.length > 0 && (
          <>
            <dt>{t('topology.confirmation')}</dt>
            <dd>
              <span className="badge badge-inferred">{t('provenance.inferred')}</span> {methodNames(link.methods.map((m) => ({ method: m })), t)}
            </dd>
          </>
        )}
        <dt>{t('topology.identity')}</dt>
        <dd>
          <ul>
            {link.identity.map((i) => (
              <li key={i.end}>
                {nodeName(topology, link.ends[i.end].node, t)}: {t(`topology.identity_status.${i.status}`)}
                {i.origin === 'inferred' && (
                  <>
                    {' '}
                    <span className="badge badge-inferred">{t('provenance.inferred')}</span> {methodNames(i.methods, t)}
                  </>
                )}
              </li>
            ))}
          </ul>
        </dd>
        <dt>{t('topology.entries')}</dt>
        <dd>
          <ul data-testid="link-entries">
            {link.entries.map((e) => (
              <li key={e.id}>
                {nodeName(topology, `device:${e.device_id}`, t)} · {e.protocol.toUpperCase()} ·{' '}
                {formatTime(e.last_seen_at, language)}
                {e.stale && <span className="badge badge-stale"> {t('provenance.stale_short')}</span>}{' '}
                <Link to={`/devices/${e.device_id}`}>{t('topology.show_evidence')}</Link>
              </li>
            ))}
          </ul>
        </dd>
      </dl>
    </>
  )
}

function GroupPanel({
  topology,
  group,
  expanded,
  onToggle,
}: {
  topology: Topology
  group: TopologyGroup
  expanded: boolean
  onToggle: (id: string) => void
}) {
  const { t } = useTranslation()
  return (
    <>
      <h3>{groupLabel(group, t)}</h3>
      <p>
        {t('topology.group_of', { device: nodeName(topology, `device:${group.device_id}`, t) })}
        {group.stale && <span className="badge badge-stale"> {t('provenance.stale_short')}</span>}
      </p>
      <button type="button" onClick={() => onToggle(group.id)}>
        {t(expanded ? 'topology.collapse_group' : 'topology.expand_group')}
      </button>
      <ul>
        {group.members.map((m) => (
          <li key={m}>{nodeName(topology, m, t)}</li>
        ))}
      </ul>
    </>
  )
}

function Tables({
  topology,
  hideStale,
  expanded,
  selected,
  onSelect,
}: {
  topology: Topology
  hideStale: boolean
  expanded: ReadonlySet<string>
  selected: string | null
  onSelect: (ref: string) => void
}) {
  const { t } = useTranslation()
  const shown = visible(topology, { hideStale, expanded })
  const select = (ref: string) => (
    <button type="button" aria-pressed={selected === ref} onClick={() => onSelect(ref)}>
      {t('topology.select')}
    </button>
  )
  return (
    <div className="card" data-testid="topology-tables">
      <h3>{t('topology.nodes_table', { count: shown.nodes.length + shown.groups.length })}</h3>
      <TableScroll label={t('topology.nodes_table', { count: shown.nodes.length + shown.groups.length })}>
        <table>
          <thead>
            <tr>
              <th>{t('topology.col.name')}</th>
              <th>{t('topology.col.kind')}</th>
              <th>{t('topology.col.state')}</th>
              <th>{t('topology.col.detail')}</th>
            </tr>
          </thead>
          <tbody>
            {shown.nodes.map((n) => (
              <tr key={n.id} data-testid={`row-${n.id}`}>
                <td>{nodeName(topology, n.id, t)}</td>
                <td>{n.kind === 'unmanaged' ? t(`topology.kind.${n.role ?? 'unknown'}`) : t(`topology.node_kind.${n.kind}`)}</td>
                <td>
                  {[n.isolated ? t('topology.isolated') : null, n.stale ? t('provenance.stale_short') : null]
                    .filter(Boolean)
                    .join(', ') || '—'}
                </td>
                <td>{select(n.id)}</td>
              </tr>
            ))}
            {shown.groups.map((g) => (
              <tr key={g.id} data-testid={`row-${g.id}`}>
                <td>{groupLabel(g, t)}</td>
                <td>{t('topology.node_kind.group')}</td>
                <td>{g.stale ? t('provenance.stale_short') : '—'}</td>
                <td>{select(g.id)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>
      <h3>{t('topology.links_table', { count: shown.links.length })}</h3>
      <TableScroll label={t('topology.links_table', { count: shown.links.length })}>
        <table>
          <thead>
            <tr>
              <th>{t('topology.col.ends')}</th>
              <th>{t('topology.col.class')}</th>
              <th>{t('topology.col.state')}</th>
              <th>{t('topology.col.detail')}</th>
            </tr>
          </thead>
          <tbody>
            {shown.links.map((l) => (
              <tr key={l.id} data-testid={`row-${l.id}`}>
                <td>
                  {endText(topology, l.ends[0], t)} — {endText(topology, l.ends[1], t)}
                </td>
                <td>
                  {t(`topology.link_class.${l.class}`)}
                  {l.mutual_ports_disagree ? ` (${t('topology.legend_link.disagree')})` : ''}
                </td>
                <td>{l.stale ? t('provenance.stale_short') : '—'}</td>
                <td>{select(l.id)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>
    </div>
  )
}

export function TopologyPage() {
  const { t } = useTranslation()
  const [load, setLoad] = useState<Load>({ state: 'loading' })
  const [hideStale, setHideStale] = useState(false)
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set())
  const [selected, setSelected] = useState<string | null>(null)
  const [cy, setCy] = useState<MapControls | null>(null)

  useEffect(() => {
    // The vendors are optional: if the device list fails, the map has none.
    const vendors = loadVendors().catch(() => new Map<number, VendorMark>())
    api
      .get<Topology>('/api/topology')
      .then(async (topology) => setLoad({ state: 'ready', topology, vendors: await vendors }))
      .catch((e) => {
        if (e instanceof ApiError && e.problems.some((p) => p.reason === 'topology_limit')) {
          setLoad({ state: 'limit', count: e.numbers.count ?? null, max: e.numbers.max_elements ?? null })
        } else {
          setLoad({ state: 'error' })
        }
      })
  }, [])

  const toggle = useCallback((id: string) => {
    setExpanded((current) => {
      const next = new Set(current)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }, [])

  if (load.state === 'loading') return <p>{t('common.loading')}</p>
  if (load.state === 'error') return <p role="alert">{t('errors.load')}</p>
  if (load.state === 'limit')
    return (
      <p role="alert" data-testid="topology-limit">
        {t('topology.limit', { count: load.count ?? '—', max: load.max ?? '—' })}
      </p>
    )

  const { topology, vendors } = load
  const node = topology.nodes.find((n) => n.id === selected)
  const link = topology.links.find((l) => l.id === selected)
  const group = topology.groups.find((g) => g.id === selected)
  return (
    <section className="topology">
      <h2>{t('topology.title')}</h2>
      <div className="topology-controls" role="group" aria-label={t('topology.controls')}>
        <label className="field-inline">
          <input type="checkbox" checked={hideStale} onChange={(e) => setHideStale(e.target.checked)} />
          {t('topology.hide_stale')}
        </label>
        <button type="button" onClick={() => setExpanded(new Set(topology.groups.map((g) => g.id)))}>
          {t('topology.expand_all')}
        </button>
        <button type="button" onClick={() => setExpanded(new Set())}>
          {t('topology.collapse_all')}
        </button>
        <button type="button" disabled={!cy} onClick={() => cy?.zoom(cy.zoom() * 1.25)}>
          {t('topology.zoom_in')}
        </button>
        <button type="button" disabled={!cy} onClick={() => cy?.zoom(cy.zoom() / 1.25)}>
          {t('topology.zoom_out')}
        </button>
        <button type="button" disabled={!cy} onClick={() => cy?.fit()}>
          {t('topology.fit')}
        </button>
        <button type="button" disabled={!cy} onClick={() => cy?.rearrange()}>
          {t('topology.rearrange')}
        </button>
      </div>
      <div className="topology-layout">
        <TopologyMap
          topology={topology}
          vendors={vendors}
          hideStale={hideStale}
          expanded={expanded}
          selected={selected}
          onSelect={setSelected}
          onReady={setCy}
        />
        <aside className="card topology-panel" aria-live="polite" data-testid="topology-panel">
          {node && <NodePanel topology={topology} node={node} />}
          {link && <LinkPanel topology={topology} link={link} />}
          {group && (
            <GroupPanel topology={topology} group={group} expanded={expanded.has(group.id)} onToggle={toggle} />
          )}
          {!node && !link && !group && <p>{t('topology.select_hint')}</p>}
        </aside>
      </div>
      <Legend />
      <Tables topology={topology} hideStale={hideStale} expanded={expanded} selected={selected} onSelect={setSelected} />
    </section>
  )
}
