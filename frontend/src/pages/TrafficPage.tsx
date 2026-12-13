/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Traffic analysis page (RF-26, RF-27; add-sflow-analysis D10,
// add-netflow-v5-input D11, web-ui spec). Every value carries its source (sFlow
// or NetFlow) and whether it is observed or estimated, with the observed share
// of a mixed NetFlow value, and its method, samples or flows, rates and parts on
// demand; counter-sample rates are marked observed. Each device says how it was
// attributed. Provisional NetFlow intervals are shaded in the chart and labelled
// in its table. The chart is drawn by uPlot, loaded by this page only (its own
// chunk), and the table under it, in a disclosure closed until asked for, lists
// the same points. With no reception in the range the page says that no flow
// data was received, never that there was no traffic.
import { useEffect, useMemo, useRef, useState } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'

import {
  api,
  type CounterRate,
  type Deviation,
  type Estimate,
  type FlowSource,
  type TrafficDeviations,
  type TrafficDimension,
  type TrafficInterface,
  type TrafficInterval,
  type TrafficStatus,
  type TrafficTop,
  type TrafficUsage,
} from '../api'
import { formatTime } from '../Provenance'
import { TableScroll } from '../TableScroll'
import { formatBitRate } from './MonitoringPage'

const PRESETS = { '1h': 1, '6h': 6, '24h': 24 } as const
type Preset = keyof typeof PRESETS | 'custom'
const DIMENSIONS: TrafficDimension[] = ['sender', 'receiver', 'protocol']

type Range = { from: Date; to: Date }
type Data = {
  usage: TrafficUsage
  tops: Record<TrafficDimension, TrafficTop>
  netflowTops: Record<TrafficDimension, TrafficTop> | null
  deviations: TrafficDeviations
  status: TrafficStatus
}
type Load = { state: 'loading' } | { state: 'error'; field?: string } | { state: 'ready'; data: Data }

function useLanguage(): string {
  const { i18n } = useTranslation()
  return i18n.resolvedLanguage ?? i18n.language
}

export function formatBytes(bytes: number, language: string): string {
  const units: [number, string][] = [
    [1e12, 'TB'],
    [1e9, 'GB'],
    [1e6, 'MB'],
    [1e3, 'kB'],
    [1, 'B'],
  ]
  const [size, unit] = units.find(([s]) => bytes >= s) ?? units[units.length - 1]
  return `${new Intl.NumberFormat(language, { maximumSignificantDigits: 3 }).format(bytes / size)} ${unit}`
}

function percent(value: number, language: string): string {
  return new Intl.NumberFormat(language, { style: 'percent', maximumFractionDigits: 1 }).format(value)
}

function query(range: Range, extra: Record<string, string> = {}): string {
  const params = new URLSearchParams({ from: range.from.toISOString(), to: range.to.toISOString(), ...extra })
  return params.toString()
}

// --- Marks ------------------------------------------------------------------------

export function sourceOf(value: { source?: FlowSource }): FlowSource {
  return value.source ?? 'sflow'
}

// The marks of a value (web-ui delta): its source (sFlow or NetFlow), whether it is
// observed or estimated with the observed share of a mixed NetFlow value, whether
// it is provisional, and on demand its method, samples or flows, rates and parts.
export function EstimateMark({ estimate, testId }: { estimate: Estimate; testId?: string }) {
  const { t } = useTranslation()
  const language = useLanguage()
  const source = sourceOf(estimate)
  const number = new Intl.NumberFormat(language)
  const rates =
    estimate.min_rate === null
      ? '—'
      : estimate.min_rate === estimate.max_rate
        ? `1:${estimate.min_rate}`
        : `1:${estimate.min_rate} – 1:${estimate.max_rate}`
  const share = estimate.observed_share
  const mixed = estimate.origin !== 'observed' && share !== undefined && share !== null && share > 0 && share < 1
  return (
    <span className="provenance" data-testid={testId}>
      <span className={`badge badge-source badge-${source}`} data-testid="value-source">
        {t(`traffic.sources.${source}`)}
      </span>
      {estimate.origin === 'observed' ? (
        <span className="badge badge-observed">{t('provenance.observed')}</span>
      ) : (
        <span className="badge badge-estimated">{t('traffic.estimated')}</span>
      )}
      {mixed && (
        <span className="muted" data-testid="observed-share">
          {t('traffic.observed_share', { share: percent(share, language) })}
        </span>
      )}
      {estimate.provisional && (
        <span className="badge badge-provisional" title={t('traffic.provisional_note')}>
          {t('traffic.provisional')}
        </span>
      )}
      {estimate.flags.map((flag) => (
        <span key={flag} className="badge badge-flag">
          {t(`traffic.flags.${flag}`, { defaultValue: flag })}
        </span>
      ))}
      <details className="provenance-details">
        <summary>{t('traffic.details')}</summary>
        <dl>
          <dt>{t('provenance.method')}</dt>
          <dd>
            {source === 'sflow'
              ? t('traffic.method_estimate')
              : t(`traffic.method_netflow.${estimate.method}`, { defaultValue: '' })}{' '}
            <code>{estimate.method}</code>
          </dd>
          {(source === 'sflow' || estimate.samples > 0) && (
            <>
              <dt>{t('traffic.samples')}</dt>
              <dd>{number.format(estimate.samples)}</dd>
              <dt>{t('traffic.sampling_rates')}</dt>
              <dd>{rates}</dd>
              <dt>{t('traffic.error')}</dt>
              <dd>
                {estimate.relative_error_95 === null ? '—' : `± ${percent(estimate.relative_error_95, language)}`}
              </dd>
            </>
          )}
          {source === 'netflow' && (
            <>
              <dt>{t('traffic.flows')}</dt>
              <dd>{number.format(estimate.flows ?? 0)}</dd>
            </>
          )}
          {estimate.parts && estimate.parts.length > 0 && (
            <>
              <dt>{t('traffic.parts')}</dt>
              <dd>
                <ul data-testid="value-parts">
                  {estimate.parts.map((part) => (
                    <li key={part.basis}>
                      {t(`traffic.bases.${part.basis}`)}: {formatBytes(part.bytes, language)} ({' '}
                      {part.origin === 'observed' ? t('provenance.observed') : t('provenance.inferred')},{' '}
                      <code>{part.method}</code>)
                    </li>
                  ))}
                </ul>
              </dd>
            </>
          )}
        </dl>
      </details>
    </span>
  )
}

function EstimateCell({ estimate, seconds, testId }: { estimate: Estimate; seconds?: boolean; testId: string }) {
  const language = useLanguage()
  const value =
    seconds && estimate.bits_per_second !== null
      ? formatBitRate(estimate.bits_per_second, language)
      : formatBytes(estimate.bytes, language)
  return (
    <td data-testid={testId}>
      <span className="rate">{value}</span> <EstimateMark estimate={estimate} />
    </td>
  )
}

function CounterCell({ rate, testId }: { rate: CounterRate | undefined; testId: string }) {
  const { t } = useTranslation()
  const language = useLanguage()
  if (rate === undefined) return <td data-testid={testId}>—</td>
  if (rate.bits_per_second === null) {
    return (
      <td data-testid={testId}>
        {t(`traffic.counter_reasons.${rate.reason}`, { defaultValue: t('traffic.counter_reasons.other') })}
      </td>
    )
  }
  return (
    <td data-testid={testId}>
      <span className="rate">{formatBitRate(rate.bits_per_second, language)}</span>{' '}
      <span className="badge badge-observed">{t('provenance.observed')}</span>{' '}
      <span className="muted">{t('traffic.method_counter')}</span>
    </td>
  )
}

function interfaceName(item: TrafficInterface, t: TFunction): string {
  return item.name ?? t('traffic.if_index', { index: item.if_index })
}

function deviceName(id: number, name: string | null, t: TFunction): string {
  return name || t('device.title', { id })
}

// --- Chart -------------------------------------------------------------------------

type Series = { key: 'est_in' | 'est_out' | 'counter_in' | 'counter_out'; values: (number | null)[] }

export function chartSeries(intervals: TrafficInterval[]): { xs: number[]; series: Series[] } {
  return {
    xs: intervals.map((i) => Date.parse(i.start) / 1000),
    series: [
      { key: 'est_in', values: intervals.map((i) => i.in.bits_per_second) },
      { key: 'est_out', values: intervals.map((i) => i.out.bits_per_second) },
      { key: 'counter_in', values: intervals.map((i) => i.counter?.in.bits_per_second ?? null) },
      { key: 'counter_out', values: intervals.map((i) => i.counter?.out.bits_per_second ?? null) },
    ],
  }
}

// The provisional NetFlow intervals as [start, end] in seconds, shaded in the chart.
export function provisionalSpans(intervals: TrafficInterval[]): [number, number][] {
  return intervals
    .filter((i) => i.provisional)
    .map((i) => {
      const start = Date.parse(i.start) / 1000
      return [start, start + i.seconds]
    })
}

// The legend of a series: sFlow estimates and counters, or NetFlow values.
export function seriesLabel(key: Series['key'], source: FlowSource): string {
  if (source === 'netflow' && key === 'est_in') return 'flow_in'
  if (source === 'netflow' && key === 'est_out') return 'flow_out'
  return key
}

const STROKES: Record<Series['key'], { stroke: string; dash?: number[] }> = {
  est_in: { stroke: '#2563eb' },
  est_out: { stroke: '#16a34a' },
  counter_in: { stroke: '#1e3a8a', dash: [6, 4] },
  counter_out: { stroke: '#14532d', dash: [6, 4] },
}

type Plot = {
  ctx: CanvasRenderingContext2D
  bbox: { left: number; top: number; width: number; height: number }
  valToPos: (value: number, scale: string, canvas: boolean) => number
}

function RateChart({ item, source }: { item: TrafficInterface; source: FlowSource }) {
  const { t } = useTranslation()
  const language = useLanguage()
  const container = useRef<HTMLDivElement>(null)
  const { xs, series } = useMemo(() => chartSeries(item.intervals), [item])
  const spans = useMemo(() => provisionalSpans(item.intervals), [item])

  useEffect(() => {
    let cancelled = false
    let plot: { destroy: () => void } | null = null
    void Promise.all([import('uplot'), import('uplot/dist/uPlot.min.css')]).then(([{ default: UPlot }]) => {
      if (cancelled || !container.current) return
      // Times and rates in the page's language, never uPlot's defaults (web-ui spec).
      const clock = new Intl.DateTimeFormat(language, { hour: '2-digit', minute: '2-digit' })
      const time = (seconds: number) => clock.format(new Date(seconds * 1000))
      plot = new UPlot(
        {
          width: container.current.clientWidth || 800,
          height: 260,
          scales: { x: { time: true } },
          series: [
            { label: t('traffic.interval'), value: (_u: unknown, v: number | null) => (v === null ? '—' : time(v)) },
            ...series.map((s) => ({
              label: t(`traffic.series.${seriesLabel(s.key, source)}`),
              ...STROKES[s.key],
              spanGaps: false,
              value: (_u: unknown, v: number | null) => (v === null ? '—' : formatBitRate(v, language)),
            })),
          ],
          axes: [
            { values: (_u: unknown, values: number[]) => values.map(time) },
            { size: 80, values: (_u: unknown, values: number[]) => values.map((v) => formatBitRate(v, language)) },
          ],
          // Provisional NetFlow intervals shaded behind the lines (web-ui delta).
          hooks: {
            drawClear: [
              (u: Plot) => {
                for (const [start, end] of spans) {
                  const left = u.valToPos(start, 'x', true)
                  const right = u.valToPos(end, 'x', true)
                  u.ctx.save()
                  u.ctx.fillStyle = 'rgba(234, 179, 8, 0.15)'
                  u.ctx.fillRect(left, u.bbox.top, right - left, u.bbox.height)
                  u.ctx.restore()
                }
              },
            ],
          },
        },
        [xs, ...series.map((s) => s.values)] as never,
        container.current,
      )
    })
    return () => {
      cancelled = true
      plot?.destroy()
    }
  }, [xs, series, spans, source, t, language])

  return (
    <div
      ref={container}
      className="traffic-chart"
      role="img"
      aria-label={t('traffic.chart_label', { name: interfaceName(item, t) })}
      data-testid="traffic-chart"
    />
  )
}

function ChartTable({ item, source }: { item: TrafficInterface; source: FlowSource }) {
  const { t } = useTranslation()
  const language = useLanguage()
  // The accessible alternative to the chart: one row per interval, so it is
  // closed until asked for (refresh-ui-style), and opened like any disclosure.
  return (
    <details className="chart-points" data-testid="chart-points">
      <summary>
        {t('traffic.chart_table_show', { value: new Intl.NumberFormat(language).format(item.intervals.length) })}
      </summary>
      <TableScroll label={t('traffic.chart_table')}>
        <table className="table" data-testid="chart-table">
          <caption>{t('traffic.chart_table')}</caption>
          <thead>
            <tr>
              <th>{t('traffic.interval')}</th>
              <th>{t(`traffic.series.${seriesLabel('est_in', source)}`)}</th>
              <th>{t(`traffic.series.${seriesLabel('est_out', source)}`)}</th>
              <th>{t('traffic.series.counter_in')}</th>
              <th>{t('traffic.series.counter_out')}</th>
            </tr>
          </thead>
          <tbody>
            {item.intervals.map((i) => (
              <tr key={i.start} data-testid={i.provisional ? 'point-provisional' : undefined}>
                <td>
                  {formatTime(i.start, language)}
                  {i.provisional && (
                    <>
                      {' '}
                      <span className="badge badge-provisional" title={t('traffic.provisional_note')}>
                        {t('traffic.provisional')}
                      </span>
                    </>
                  )}
                </td>
                <EstimateCell estimate={i.in} seconds testId="point-est-in" />
                <EstimateCell estimate={i.out} seconds testId="point-est-out" />
                <CounterCell rate={i.counter?.in} testId="point-counter-in" />
                <CounterCell rate={i.counter?.out} testId="point-counter-out" />
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>
    </details>
  )
}

// --- Sections ------------------------------------------------------------------------

type UsageDevice = TrafficUsage['devices'][number]

// sFlow rows keep their key; NetFlow rows of the same device are another row.
export function usageKey(device: UsageDevice, item: TrafficInterface): string {
  const base = `${device.device_id}:${item.if_index}`
  return sourceOf(device) === 'netflow' ? `netflow-${base}` : base
}

function AttributionNote({ device }: { device: UsageDevice }) {
  const { t } = useTranslation()
  const methods = device.attribution?.methods ?? []
  if (methods.length === 0) return null
  return (
    <div className="muted" data-testid="attribution">
      {t('traffic.attribution_label')}:{' '}
      {methods.map((m) => t(`traffic.attribution.${m}`, { defaultValue: m })).join(', ')}
    </div>
  )
}

function UsageSection({ usage, chosen, onChoose }: { usage: TrafficUsage; chosen: string | null; onChoose: (key: string) => void }) {
  const { t } = useTranslation()
  return (
    <section className="card" data-testid="usage">
      <h3>{t('traffic.usage')}</h3>
      <TableScroll label={t('traffic.usage')}>
        <table className="table">
          <thead>
            <tr>
              <th>{t('traffic.device')}</th>
              <th>{t('traffic.interface')}</th>
              <th>{t('traffic.in')}</th>
              <th>{t('traffic.out')}</th>
              <th>{t('traffic.chart')}</th>
            </tr>
          </thead>
          <tbody>
            {usage.devices.flatMap((d) =>
              d.interfaces.map((item) => {
                const key = usageKey(d, item)
                return (
                  <tr key={key} data-testid={`usage-${key}`}>
                    <td>
                      <Link to={`/devices/${d.device_id}`}>{deviceName(d.device_id, d.sys_name, t)}</Link>
                      <AttributionNote device={d} />
                    </td>
                    <td>
                      <span className="if-name">{interfaceName(item, t)}</span>
                      {!item.in_inventory && <div className="muted">{t('traffic.not_in_inventory')}</div>}
                    </td>
                    <EstimateCell estimate={item.in} seconds testId="usage-in" />
                    <EstimateCell estimate={item.out} seconds testId="usage-out" />
                    <td>
                      <button type="button" aria-pressed={chosen === key} onClick={() => onChoose(key)}>
                        {t('traffic.show_chart')}
                      </button>
                    </td>
                  </tr>
                )
              }),
            )}
          </tbody>
        </table>
      </TableScroll>
    </section>
  )
}

function TopTable({ top }: { top: TrafficTop }) {
  const { t } = useTranslation()
  const language = useLanguage()
  const source = sourceOf(top)
  const rows = [
    ...top.items.map((item) => ({ key: item.key, label: item.key, estimate: item as Estimate })),
    ...(top.other ? [{ key: 'other', label: t('traffic.other'), estimate: top.other }] : []),
  ]
  const title = t(`traffic.top.${top.dimension}`)
  return (
    <div className="card" data-testid={source === 'netflow' ? `top-netflow-${top.dimension}` : `top-${top.dimension}`}>
      <h3>{source === 'netflow' ? t('traffic.top_source', { title, source: t('traffic.sources.netflow') }) : title}</h3>
      {rows.length === 0 ? (
        <p className="muted">{t('traffic.top_empty')}</p>
      ) : (
        <TableScroll label={source === 'netflow' ? t('traffic.top_source', { title, source: t('traffic.sources.netflow') }) : title}>
          <table className="table">
            <thead>
              <tr>
                <th>{t(`traffic.key.${top.dimension}`)}</th>
                <th>{t('traffic.share')}</th>
                <th>{t('traffic.bytes')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const share = top.total_bytes ? row.estimate.bytes / top.total_bytes : 0
                return (
                  <tr key={row.key} data-testid="top-row">
                    <td>{row.label}</td>
                    <td>
                      <span className="bar" aria-hidden="true">
                        <span className="bar-fill" style={{ width: `${(share * 100).toFixed(1)}%` }} />
                      </span>{' '}
                      {percent(share, language)}
                    </td>
                    <EstimateCell estimate={row.estimate} testId="top-value" />
                  </tr>
                )
              })}
            </tbody>
          </table>
        </TableScroll>
      )}
    </div>
  )
}

function deviationKey(d: Deviation, t: TFunction): string {
  if (d.dimension !== 'interface') return d.key
  const [index, direction] = d.key.split('/')
  return t('traffic.interface_key', { index, direction: t(`traffic.${direction}`) })
}

function DeviationsSection({ deviations }: { deviations: TrafficDeviations }) {
  const { t } = useTranslation()
  const language = useLanguage()
  const number = new Intl.NumberFormat(language, { maximumFractionDigits: 1 })
  return (
    <section className="card" data-testid="deviations">
      <h3>{t('traffic.deviations')}</h3>
      <p className="muted">
        {t('traffic.deviation_rule', {
          factor: number.format(deviations.parameters.factor),
          baseline: deviations.parameters.baseline_intervals,
          min_baseline: deviations.parameters.min_baseline,
          min_samples: deviations.parameters.min_samples,
        })}
      </p>
      <h4>{t('traffic.reliable')}</h4>
      {deviations.deviations.length === 0 ? (
        <p data-testid="no-deviations">{t('traffic.no_deviations')}</p>
      ) : (
        <TableScroll label={t('traffic.reliable')}>
          <table className="table" data-testid="reliable">
            <thead>
              <tr>
                <th>{t('traffic.interval')}</th>
                <th>{t('traffic.device')}</th>
                <th>{t('traffic.source')}</th>
                <th>{t('traffic.dimension')}</th>
                <th>{t('traffic.key_label')}</th>
                <th>{t('traffic.bytes')}</th>
                <th>{t('traffic.mean')}</th>
                <th>{t('traffic.ratio')}</th>
                <th>{t('traffic.baseline')}</th>
              </tr>
            </thead>
            <tbody>
              {deviations.deviations.map((d) => (
                <tr key={`${d.interval_start}-${d.device_id}-${sourceOf(d)}-${d.dimension}-${d.key}`} data-testid="deviation">
                  <td>{formatTime(d.interval_start, language)}</td>
                  <td>{deviceName(d.device_id, d.sys_name, t)}</td>
                  <td>{t(`traffic.sources.${sourceOf(d)}`)}</td>
                  <td>{t(`traffic.dimensions.${d.dimension}`)}</td>
                  <td>{deviationKey(d, t)}</td>
                  <td>
                    {formatBytes(d.bytes, language)} <span className="badge badge-estimated">{t('traffic.estimated')}</span>
                  </td>
                  <td>{d.evidence ? formatBytes(d.evidence.mean_bytes, language) : '—'}</td>
                  <td>
                    {d.ratio ? `× ${number.format(d.ratio)}` : '—'}{' '}
                    <span className="muted">{t('traffic.factor', { factor: number.format(d.evidence?.factor ?? 0) })}</span>
                  </td>
                  <td>
                    <details className="provenance-details">
                      <summary>{t('traffic.baseline_count', { count: d.evidence?.baseline_intervals.length ?? 0 })}</summary>
                      <ul>
                        {d.evidence?.baseline_intervals.map((start) => <li key={start}>{formatTime(start, language)}</li>)}
                      </ul>
                    </details>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
      <h4>{t('traffic.insufficient')}</h4>
      {deviations.insufficient.length === 0 ? (
        <p className="muted">{t('traffic.no_insufficient')}</p>
      ) : (
        <TableScroll label={t('traffic.insufficient')}>
          <table className="table" data-testid="insufficient">
            <thead>
              <tr>
                <th>{t('traffic.interval')}</th>
                <th>{t('traffic.device')}</th>
                <th>{t('traffic.source')}</th>
                <th>{t('traffic.dimension')}</th>
                <th>{t('traffic.key_label')}</th>
                <th>{t('traffic.samples')}</th>
                <th>{t('traffic.why')}</th>
              </tr>
            </thead>
            <tbody>
              {deviations.insufficient.map((d) => (
                <tr key={`${d.interval_start}-${d.device_id}-${sourceOf(d)}-${d.dimension}-${d.key}`} data-testid="insufficient-row">
                  <td>{formatTime(d.interval_start, language)}</td>
                  <td>{deviceName(d.device_id, d.sys_name, t)}</td>
                  <td>{t(`traffic.sources.${sourceOf(d)}`)}</td>
                  <td>{t(`traffic.dimensions.${d.dimension}`)}</td>
                  <td>{deviationKey(d, t)}</td>
                  <td>{d.samples}</td>
                  <td>{t(`traffic.insufficient_reasons.${d.reason}`)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
      <p className="muted">{t('traffic.deviation_limits')}</p>
    </section>
  )
}

function StatusSection({ status }: { status: TrafficStatus }) {
  const { t } = useTranslation()
  const language = useLanguage()
  const number = new Intl.NumberFormat(language)
  type Sender = {
    device: string
    agent: string
    source: FlowSource
    port: number | null
    attribution: string | null
    datagrams: number
    gaps: number
    lost: number
    offset: number | null
  }
  const agents = new Map<string, Sender>()
  for (const a of status.accepted) {
    const source = sourceOf(a)
    const key = `${a.device_id}|${source}|${a.agent_address}|${a.listen_port ?? ''}`
    const found = agents.get(key) ?? {
      device: deviceName(a.device_id, a.sys_name, t),
      agent: a.agent_address,
      source,
      port: a.listen_port ?? null,
      attribution: a.attribution?.method ?? null,
      datagrams: 0,
      gaps: 0,
      lost: 0,
      offset: null,
    }
    found.datagrams += a.datagrams
    found.gaps += a.sequence_gaps
    found.lost += a.lost_flows ?? 0
    const offset = a.clock_offset_ms ?? null
    if (offset !== null && (found.offset === null || Math.abs(offset) > Math.abs(found.offset))) {
      found.offset = offset
    }
    agents.set(key, found)
  }
  const anyNetflow = [...agents.values()].some((a) => a.source === 'netflow')
  const drops = Object.entries(status.drops_by_reason).sort(([a], [b]) => a.localeCompare(b))
  const protocols = Object.entries(status.drops_by_protocol).sort(([a], [b]) => a.localeCompare(b))
  const ports = Object.entries(status.drops_by_port ?? {}).sort(([a], [b]) => Number(a) - Number(b))
  const assignments = status.assignments ?? []
  return (
    <section className="card" data-testid="receiver-status">
      <h3>{t('traffic.status')}</h3>
      <p data-testid="accepted-total">{t('traffic.accepted_total', { count: status.accepted_total, value: number.format(status.accepted_total) })}</p>
      {agents.size > 0 && (
        <TableScroll label={t('traffic.status')}>
          <table className="table">
            <thead>
              <tr>
                <th>{t('traffic.device')}</th>
                <th>{t('traffic.source')}</th>
                <th>{t('traffic.agent')}</th>
                {anyNetflow && <th>{t('traffic.port')}</th>}
                <th>{t('traffic.datagrams')}</th>
                <th>{t('traffic.sequence_gaps')}</th>
                {anyNetflow && <th>{t('traffic.lost_flows')}</th>}
                {anyNetflow && <th>{t('traffic.clock_offset')}</th>}
              </tr>
            </thead>
            <tbody>
              {[...agents.values()].map((a) => (
                <tr key={`${a.device}|${a.source}|${a.agent}|${a.port}`} data-testid={`sender-${a.source}`}>
                  <td>
                    {a.device}
                    {a.attribution && a.source === 'netflow' && (
                      <div className="muted">
                        {t('traffic.attribution_label')}: {t(`traffic.attribution.${a.attribution}`, { defaultValue: a.attribution })}
                      </div>
                    )}
                  </td>
                  <td>{t(`traffic.sources.${a.source}`)}</td>
                  <td>{a.agent}</td>
                  {anyNetflow && <td>{a.port ?? '—'}</td>}
                  <td>{number.format(a.datagrams)}</td>
                  <td>{a.source === 'sflow' ? number.format(a.gaps) : '—'}</td>
                  {anyNetflow && <td data-testid="lost-flows">{a.source === 'netflow' ? number.format(a.lost) : '—'}</td>}
                  {anyNetflow && (
                    <td>
                      {a.offset === null
                        ? '—'
                        : t('traffic.clock_offset_value', { seconds: new Intl.NumberFormat(language, { maximumFractionDigits: 1 }).format(a.offset / 1000) })}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
      {assignments.length > 0 && (
        <>
          <h4>{t('traffic.assignments')}</h4>
          <TableScroll label={t('traffic.assignments')}>
            <table className="table" data-testid="assignments">
              <thead>
                <tr>
                  <th>{t('traffic.port')}</th>
                  <th>{t('traffic.assignment_address')}</th>
                  <th>{t('traffic.assignment_state')}</th>
                  <th>{t('traffic.device')}</th>
                  <th>{t('traffic.mismatch')}</th>
                </tr>
              </thead>
              <tbody>
                {assignments.map((a) => (
                  <tr key={a.port} data-testid={`assignment-${a.port}`}>
                    <td>{a.port}</td>
                    <td>{a.address}</td>
                    <td>{t(`traffic.assignment_states.${a.state}`)}</td>
                    <td>{a.device_id ? deviceName(a.device_id, a.sys_name, t) : '—'}</td>
                    <td>{number.format(a.assignment_mismatch)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        </>
      )}
      <h4>{t('traffic.dropped')}</h4>
      {drops.length === 0 ? (
        <p className="muted">{t('traffic.no_drops')}</p>
      ) : (
        <TableScroll label={t('traffic.dropped')}>
          <table className="table" data-testid="drops">
            <thead>
              <tr>
                <th>{t('traffic.reason')}</th>
                <th>{t('traffic.datagrams')}</th>
              </tr>
            </thead>
            <tbody>
              {drops.map(([reason, count]) => (
                <tr key={reason} data-testid={`drop-${reason}`}>
                  <td>{t(`traffic.drop_reasons.${reason}`, { defaultValue: reason })}</td>
                  <td>{number.format(count)}</td>
                </tr>
              ))}
              {protocols.map(([protocol, count]) => (
                <tr key={protocol} data-testid={`drop-protocol-${protocol}`}>
                  <td className="indent">{t('traffic.other_protocol', { protocol })}</td>
                  <td>{number.format(count)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
      {ports.length > 0 && (
        <>
          <h4>{t('traffic.drops_per_port')}</h4>
          <TableScroll label={t('traffic.drops_per_port')}>
            <table className="table" data-testid="drops-per-port">
              <thead>
                <tr>
                  <th>{t('traffic.port')}</th>
                  <th>{t('traffic.reason')}</th>
                  <th>{t('traffic.datagrams')}</th>
                </tr>
              </thead>
              <tbody>
                {ports.flatMap(([port, reasons]) =>
                  Object.entries(reasons).map(([reason, count]) => (
                    <tr key={`${port}-${reason}`} data-testid={`port-drop-${port}-${reason}`}>
                      <td>{port}</td>
                      <td>{t(`traffic.drop_reasons.${reason}`, { defaultValue: reason })}</td>
                      <td>{number.format(count)}</td>
                    </tr>
                  )),
                )}
              </tbody>
            </table>
          </TableScroll>
        </>
      )}
    </section>
  )
}

// --- Page -----------------------------------------------------------------------------

function toLocalInput(date: Date): string {
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60_000)
  return local.toISOString().slice(0, 16)
}

export function TrafficPage() {
  const { t } = useTranslation()
  const [preset, setPreset] = useState<Preset>('1h')
  const [custom, setCustom] = useState(() => {
    const to = new Date()
    return { from: toLocalInput(new Date(to.getTime() - 3_600_000)), to: toLocalInput(to) }
  })
  const [range, setRange] = useState<Range>(() => {
    const to = new Date()
    return { from: new Date(to.getTime() - 3_600_000), to }
  })
  // The result of the range it was loaded for: another range reads as loading.
  const [result, setResult] = useState<{ key: string; load: Load } | null>(null)
  const key = query(range)
  const load: Load = result?.key === key ? result.load : { state: 'loading' }
  const [chosen, setChosen] = useState<string | null>(null)

  function choosePreset(value: Preset) {
    setPreset(value)
    if (value !== 'custom') {
      const to = new Date()
      setRange({ from: new Date(to.getTime() - PRESETS[value] * 3_600_000), to })
    }
  }

  useEffect(() => {
    let cancelled = false
    const q = query(range)
    Promise.all([
      api.get<TrafficUsage>(`/api/traffic/interfaces?${q}`),
      ...DIMENSIONS.map((dimension) => api.get<TrafficTop>(`/api/traffic/top?${query(range, { dimension })}`)),
      api.get<TrafficDeviations>(`/api/traffic/deviations?${q}`),
      api.get<TrafficStatus>(`/api/traffic/status?${q}`),
    ])
      .then(async ([usage, sender, receiver, protocol, deviations, status]) => {
        // The NetFlow tops are asked for only when NetFlow was received: the two
        // sources are never added together, so each has its own tables.
        const received = (status as TrafficStatus).accepted.some((a) => sourceOf(a) === 'netflow')
        const netflow = received
          ? await Promise.all(
              DIMENSIONS.map((dimension) =>
                api.get<TrafficTop>(`/api/traffic/top?${query(range, { dimension, source: 'netflow' })}`),
              ),
            )
          : null
        if (cancelled) return
        setResult({
          key: q,
          load: {
            state: 'ready',
            data: {
              usage: usage as TrafficUsage,
              tops: {
                sender: sender as TrafficTop,
                receiver: receiver as TrafficTop,
                protocol: protocol as TrafficTop,
              },
              netflowTops: netflow
                ? { sender: netflow[0], receiver: netflow[1], protocol: netflow[2] }
                : null,
              deviations: deviations as TrafficDeviations,
              status: status as TrafficStatus,
            },
          },
        })
      })
      .catch((error: unknown) => {
        if (cancelled) return
        const field = (error as { problems?: { field: string }[] }).problems?.[0]?.field
        setResult({ key: q, load: { state: 'error', field } })
      })
    return () => {
      cancelled = true
    }
  }, [range])

  const data = load.state === 'ready' ? load.data : null
  const hasData = data !== null && data.status.accepted.length > 0
  const chosenItem =
    data && chosen
      ? data.usage.devices
          .flatMap((device) => device.interfaces.map((item) => ({ device, item })))
          .find(({ device, item }) => usageKey(device, item) === chosen) ?? null
      : null
  const anySflow = data?.status.accepted.some((a) => sourceOf(a) === 'sflow') ?? false

  return (
    <section className="page" data-testid="traffic-page">
      <h2>{t('traffic.title')}</h2>
      <p className="muted">{t('traffic.intro')}</p>
      <form
        className="card traffic-range"
        onSubmit={(e) => {
          e.preventDefault()
          setRange({ from: new Date(custom.from), to: new Date(custom.to) })
        }}
      >
        <label>
          <span>{t('traffic.range')}</span>
          <select value={preset} onChange={(e) => choosePreset(e.target.value as Preset)} data-testid="range">
            {(['1h', '6h', '24h', 'custom'] as const).map((value) => (
              <option key={value} value={value}>
                {t(`traffic.ranges.${value}`)}
              </option>
            ))}
          </select>
        </label>
        {preset === 'custom' && (
          <>
            <label>
              <span>{t('traffic.from')}</span>
              <input type="datetime-local" value={custom.from} onChange={(e) => setCustom({ ...custom, from: e.target.value })} />
            </label>
            <label>
              <span>{t('traffic.to')}</span>
              <input type="datetime-local" value={custom.to} onChange={(e) => setCustom({ ...custom, to: e.target.value })} />
            </label>
            <button type="submit">{t('traffic.apply')}</button>
          </>
        )}
      </form>

      {load.state === 'loading' && <p>{t('common.loading')}</p>}
      {load.state === 'error' && (
        <p className="error" role="alert">
          {load.field ? t('traffic.range_error') : t('traffic.load_error')}
        </p>
      )}
      {data && !hasData && (
        <p className="card notice" data-testid="no-data">
          {t('traffic.no_data')}
        </p>
      )}
      {data && hasData && (
        <>
          <UsageSection usage={data.usage} chosen={chosen} onChoose={setChosen} />
          {chosenItem && (
            <section className="card" data-testid="chart-section">
              <h3>
                {t('traffic.chart_title', {
                  device: deviceName(chosenItem.device.device_id, chosenItem.device.sys_name, t),
                  name: interfaceName(chosenItem.item, t),
                })}
              </h3>
              <p className="muted">
                {sourceOf(chosenItem.device) === 'netflow' ? t('traffic.chart_note_netflow') : t('traffic.chart_note')}
              </p>
              <RateChart item={chosenItem.item} source={sourceOf(chosenItem.device)} />
              <ChartTable item={chosenItem.item} source={sourceOf(chosenItem.device)} />
            </section>
          )}
          {(anySflow || !data.netflowTops) && (
            <div className="traffic-tops">
              {DIMENSIONS.map((dimension) => (
                <TopTable key={dimension} top={data.tops[dimension]} />
              ))}
            </div>
          )}
          {data.netflowTops && (
            <div className="traffic-tops" data-testid="netflow-tops">
              {DIMENSIONS.map((dimension) => (
                <TopTable key={dimension} top={{ ...data.netflowTops![dimension], source: 'netflow' }} />
              ))}
            </div>
          )}
          <DeviationsSection deviations={data.deviations} />
        </>
      )}
      {data && <StatusSection status={data.status} />}
    </section>
  )
}
