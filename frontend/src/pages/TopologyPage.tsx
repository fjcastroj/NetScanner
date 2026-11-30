/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Topology page (RF-21; add-topology-view D8, web-ui spec). The map is drawn
// by Cytoscape.js, loaded on this page only (its own chunk), from the elements
// of `toElements`. Everything the map shows is also in the tables below it,
// which are the keyboard and screen-reader way through the page: selecting a
// row opens the same detail panel as selecting on the map.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'

import { api, ApiError, type Topology, type TopologyGroup, type TopologyLink, type TopologyNode } from '../api'
import { formatTime } from '../Provenance'
import { groupLabel, nodeLabel, toElements, visible } from '../topology/elements'

type Cy = {
  destroy: () => void
  on: (event: string, selector: string, handler: (e: { target: { data: (k: string) => string } }) => void) => void
  $: (selector: string) => { unselect: () => void }
  getElementById: (id: string) => { select: () => void; empty?: () => boolean }
  fit: () => void
  zoom: (level?: number) => number
}

// Shapes and line styles, not colour alone, tell the types apart (D8).
const STYLE = [
  {
    selector: 'node',
    style: {
      label: 'data(label)',
      'text-wrap': 'wrap',
      'text-valign': 'bottom',
      'text-margin-y': 4,
      'font-size': 10,
      width: 26,
      height: 26,
      'background-color': '#6b7280',
      'border-width': 1,
      'border-color': '#374151',
    },
  },
  { selector: 'node.managed', style: { shape: 'round-rectangle', 'background-color': '#2563eb', width: 34 } },
  { selector: 'node.unmanaged', style: { shape: 'ellipse', 'background-color': '#9ca3af' } },
  { selector: 'node.ambiguous', style: { shape: 'diamond', 'background-color': '#f59e0b' } },
  { selector: 'node.group', style: { shape: 'hexagon', 'background-color': '#a78bfa', width: 34, height: 30 } },
  { selector: 'node.isolated', style: { 'border-style': 'dashed', 'border-width': 3, 'border-color': '#dc2626' } },
  { selector: 'edge', style: { width: 2, 'curve-style': 'bezier', 'line-color': '#4b5563' } },
  { selector: 'edge.confirmed', style: { 'line-style': 'solid', width: 3, 'line-color': '#15803d' } },
  { selector: 'edge.one-sided', style: { 'line-style': 'dashed' } },
  { selector: 'edge.disagree', style: { 'line-style': 'dotted', 'line-color': '#b45309' } },
  { selector: 'edge.group-link', style: { width: 1, 'line-color': '#a78bfa' } },
  { selector: '.stale', style: { opacity: 0.45 } },
  { selector: ':selected', style: { 'overlay-color': '#2563eb', 'overlay-opacity': 0.25, 'overlay-padding': 6 } },
]

type Load =
  | { state: 'loading' }
  | { state: 'error' }
  | { state: 'limit'; count: number | null; max: number | null }
  | { state: 'ready'; topology: Topology }

function TopologyMap({
  topology,
  hideStale,
  expanded,
  selected,
  onSelect,
  onReady,
}: {
  topology: Topology
  hideStale: boolean
  expanded: ReadonlySet<string>
  selected: string | null
  onSelect: (ref: string) => void
  onReady: (cy: Cy | null) => void
}) {
  const { t } = useTranslation()
  const container = useRef<HTMLDivElement>(null)
  const cy = useRef<Cy | null>(null)
  const elements = useMemo(
    () => toElements(topology, { hideStale, expanded }, t),
    [topology, hideStale, expanded, t],
  )

  useEffect(() => {
    let cancelled = false
    void import('cytoscape').then(({ default: cytoscape }) => {
      if (cancelled || !container.current) return
      const instance = cytoscape({
        container: container.current,
        elements,
        style: STYLE,
        layout: { name: 'cose', animate: false },
        wheelSensitivity: 0.3,
      } as never) as unknown as Cy
      instance.on('tap', 'node, edge', (e) => onSelect(e.target.data('ref')))
      cy.current = instance
      onReady(instance)
    })
    return () => {
      cancelled = true
      cy.current?.destroy()
      cy.current = null
      onReady(null)
    }
  }, [elements, onSelect, onReady])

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

function Legend() {
  const { t } = useTranslation()
  return (
    <div className="card topology-legend" data-testid="legend">
      <h3>{t('topology.legend')}</h3>
      <ul>
        {(['managed', 'unmanaged', 'ambiguous', 'group', 'isolated'] as const).map((kind) => (
          <li key={kind}>
            <span className={`legend-node legend-${kind}`} aria-hidden="true" /> {t(`topology.legend_node.${kind}`)}
          </li>
        ))}
        {(['confirmed', 'one_sided', 'disagree'] as const).map((kind) => (
          <li key={kind}>
            <span className={`legend-line legend-${kind}`} aria-hidden="true" /> {t(`topology.legend_link.${kind}`)}
          </li>
        ))}
        <li>
          <span className="legend-node legend-stale" aria-hidden="true" /> {t('topology.legend_stale')}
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
      <h3>{t('topology.links_table', { count: shown.links.length })}</h3>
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
    </div>
  )
}

export function TopologyPage() {
  const { t } = useTranslation()
  const [load, setLoad] = useState<Load>({ state: 'loading' })
  const [hideStale, setHideStale] = useState(false)
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set())
  const [selected, setSelected] = useState<string | null>(null)
  const [cy, setCy] = useState<Cy | null>(null)

  useEffect(() => {
    api
      .get<Topology>('/api/topology')
      .then((topology) => setLoad({ state: 'ready', topology }))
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

  const { topology } = load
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
      </div>
      <div className="topology-layout">
        <TopologyMap
          topology={topology}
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
