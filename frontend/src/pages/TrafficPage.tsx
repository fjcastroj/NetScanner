/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Traffic analysis page (RF-26, RF-27; add-sflow-analysis D10, web-ui spec).
// Every value estimated from flow samples carries the "estimated" mark, with
// method, samples, sampling rates and error on demand; counter-sample rates
// are marked observed. The chart is drawn by uPlot, loaded by this page only
// (its own chunk), and the table under it lists the same points. With no
// reception in the range the page says that no sFlow data was received,
// never that there was no traffic.
import { useEffect, useMemo, useRef, useState } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'

import {
  api,
  type CounterRate,
  type Deviation,
  type Estimate,
  type TrafficDeviations,
  type TrafficDimension,
  type TrafficInterface,
  type TrafficInterval,
  type TrafficStatus,
  type TrafficTop,
  type TrafficUsage,
} from '../api'
import { formatTime } from '../Provenance'
import { formatBitRate } from './MonitoringPage'

const PRESETS = { '1h': 1, '6h': 6, '24h': 24 } as const
type Preset = keyof typeof PRESETS | 'custom'
const DIMENSIONS: TrafficDimension[] = ['sender', 'receiver', 'protocol']

type Range = { from: Date; to: Date }
type Data = {
  usage: TrafficUsage
  tops: Record<TrafficDimension, TrafficTop>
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

export function EstimateMark({ estimate, testId }: { estimate: Estimate; testId?: string }) {
  const { t } = useTranslation()
  const language = useLanguage()
  const rates =
    estimate.min_rate === null
      ? '—'
      : estimate.min_rate === estimate.max_rate
        ? `1:${estimate.min_rate}`
        : `1:${estimate.min_rate} – 1:${estimate.max_rate}`
  return (
    <span className="provenance" data-testid={testId}>
      <span className="badge badge-estimated">{t('traffic.estimated')}</span>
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
            {t('traffic.method_estimate')} <code>{estimate.method}</code>
          </dd>
          <dt>{t('traffic.samples')}</dt>
          <dd>{new Intl.NumberFormat(language).format(estimate.samples)}</dd>
          <dt>{t('traffic.sampling_rates')}</dt>
          <dd>{rates}</dd>
          <dt>{t('traffic.error')}</dt>
          <dd>
            {estimate.relative_error_95 === null ? '—' : `± ${percent(estimate.relative_error_95, language)}`}
          </dd>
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

const STROKES: Record<Series['key'], { stroke: string; dash?: number[] }> = {
  est_in: { stroke: '#2563eb' },
  est_out: { stroke: '#16a34a' },
  counter_in: { stroke: '#1e3a8a', dash: [6, 4] },
  counter_out: { stroke: '#14532d', dash: [6, 4] },
}

function RateChart({ item }: { item: TrafficInterface }) {
  const { t } = useTranslation()
  const language = useLanguage()
  const container = useRef<HTMLDivElement>(null)
  const { xs, series } = useMemo(() => chartSeries(item.intervals), [item])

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
              label: t(`traffic.series.${s.key}`),
              ...STROKES[s.key],
              spanGaps: false,
              value: (_u: unknown, v: number | null) => (v === null ? '—' : formatBitRate(v, language)),
            })),
          ],
          axes: [
            { values: (_u: unknown, values: number[]) => values.map(time) },
            { size: 80, values: (_u: unknown, values: number[]) => values.map((v) => formatBitRate(v, language)) },
          ],
        },
        [xs, ...series.map((s) => s.values)] as never,
        container.current,
      )
    })
    return () => {
      cancelled = true
      plot?.destroy()
    }
  }, [xs, series, t, language])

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

function ChartTable({ item }: { item: TrafficInterface }) {
  const { t } = useTranslation()
  const language = useLanguage()
  return (
    <table className="table" data-testid="chart-table">
      <caption>{t('traffic.chart_table')}</caption>
      <thead>
        <tr>
          <th>{t('traffic.interval')}</th>
          <th>{t('traffic.series.est_in')}</th>
          <th>{t('traffic.series.est_out')}</th>
          <th>{t('traffic.series.counter_in')}</th>
          <th>{t('traffic.series.counter_out')}</th>
        </tr>
      </thead>
      <tbody>
        {item.intervals.map((i) => (
          <tr key={i.start}>
            <td>{formatTime(i.start, language)}</td>
            <EstimateCell estimate={i.in} seconds testId="point-est-in" />
            <EstimateCell estimate={i.out} seconds testId="point-est-out" />
            <CounterCell rate={i.counter?.in} testId="point-counter-in" />
            <CounterCell rate={i.counter?.out} testId="point-counter-out" />
          </tr>
        ))}
      </tbody>
    </table>
  )
}

// --- Sections ------------------------------------------------------------------------

function UsageSection({ usage, chosen, onChoose }: { usage: TrafficUsage; chosen: string | null; onChoose: (key: string) => void }) {
  const { t } = useTranslation()
  return (
    <section className="card" data-testid="usage">
      <h3>{t('traffic.usage')}</h3>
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
              const key = `${d.device_id}:${item.if_index}`
              return (
                <tr key={key} data-testid={`usage-${key}`}>
                  <td>
                    <Link to={`/devices/${d.device_id}`}>{deviceName(d.device_id, d.sys_name, t)}</Link>
                  </td>
                  <td>
                    {interfaceName(item, t)}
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
    </section>
  )
}

function TopTable({ top }: { top: TrafficTop }) {
  const { t } = useTranslation()
  const language = useLanguage()
  const rows = [
    ...top.items.map((item) => ({ key: item.key, label: item.key, estimate: item as Estimate })),
    ...(top.other ? [{ key: 'other', label: t('traffic.other'), estimate: top.other }] : []),
  ]
  return (
    <div className="card" data-testid={`top-${top.dimension}`}>
      <h3>{t(`traffic.top.${top.dimension}`)}</h3>
      {rows.length === 0 ? (
        <p className="muted">{t('traffic.top_empty')}</p>
      ) : (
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
        <table className="table" data-testid="reliable">
          <thead>
            <tr>
              <th>{t('traffic.interval')}</th>
              <th>{t('traffic.device')}</th>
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
              <tr key={`${d.interval_start}-${d.device_id}-${d.dimension}-${d.key}`} data-testid="deviation">
                <td>{formatTime(d.interval_start, language)}</td>
                <td>{deviceName(d.device_id, d.sys_name, t)}</td>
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
      )}
      <h4>{t('traffic.insufficient')}</h4>
      {deviations.insufficient.length === 0 ? (
        <p className="muted">{t('traffic.no_insufficient')}</p>
      ) : (
        <table className="table" data-testid="insufficient">
          <thead>
            <tr>
              <th>{t('traffic.interval')}</th>
              <th>{t('traffic.device')}</th>
              <th>{t('traffic.dimension')}</th>
              <th>{t('traffic.key_label')}</th>
              <th>{t('traffic.samples')}</th>
              <th>{t('traffic.why')}</th>
            </tr>
          </thead>
          <tbody>
            {deviations.insufficient.map((d) => (
              <tr key={`${d.interval_start}-${d.device_id}-${d.dimension}-${d.key}`} data-testid="insufficient-row">
                <td>{formatTime(d.interval_start, language)}</td>
                <td>{deviceName(d.device_id, d.sys_name, t)}</td>
                <td>{t(`traffic.dimensions.${d.dimension}`)}</td>
                <td>{deviationKey(d, t)}</td>
                <td>{d.samples}</td>
                <td>{t(`traffic.insufficient_reasons.${d.reason}`)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="muted">{t('traffic.deviation_limits')}</p>
    </section>
  )
}

function StatusSection({ status }: { status: TrafficStatus }) {
  const { t } = useTranslation()
  const language = useLanguage()
  const number = new Intl.NumberFormat(language)
  const agents = new Map<string, { device: string; agent: string; datagrams: number; gaps: number }>()
  for (const a of status.accepted) {
    const key = `${a.device_id}|${a.agent_address}`
    const found = agents.get(key) ?? { device: deviceName(a.device_id, a.sys_name, t), agent: a.agent_address, datagrams: 0, gaps: 0 }
    found.datagrams += a.datagrams
    found.gaps += a.sequence_gaps
    agents.set(key, found)
  }
  const drops = Object.entries(status.drops_by_reason).sort(([a], [b]) => a.localeCompare(b))
  const protocols = Object.entries(status.drops_by_protocol).sort(([a], [b]) => a.localeCompare(b))
  return (
    <section className="card" data-testid="receiver-status">
      <h3>{t('traffic.status')}</h3>
      <p data-testid="accepted-total">{t('traffic.accepted_total', { count: status.accepted_total, value: number.format(status.accepted_total) })}</p>
      {agents.size > 0 && (
        <table className="table">
          <thead>
            <tr>
              <th>{t('traffic.device')}</th>
              <th>{t('traffic.agent')}</th>
              <th>{t('traffic.datagrams')}</th>
              <th>{t('traffic.sequence_gaps')}</th>
            </tr>
          </thead>
          <tbody>
            {[...agents.values()].map((a) => (
              <tr key={`${a.device}|${a.agent}`}>
                <td>{a.device}</td>
                <td>{a.agent}</td>
                <td>{number.format(a.datagrams)}</td>
                <td>{number.format(a.gaps)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h4>{t('traffic.dropped')}</h4>
      {drops.length === 0 ? (
        <p className="muted">{t('traffic.no_drops')}</p>
      ) : (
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
      .then(([usage, sender, receiver, protocol, deviations, status]) => {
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
          .find(({ device, item }) => `${device.device_id}:${item.if_index}` === chosen) ?? null
      : null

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
              <p className="muted">{t('traffic.chart_note')}</p>
              <RateChart item={chosenItem.item} />
              <ChartTable item={chosenItem.item} />
            </section>
          )}
          <div className="traffic-tops">
            {DIMENSIONS.map((dimension) => (
              <TopTable key={dimension} top={data.tops[dimension]} />
            ))}
          </div>
          <DeviationsSection deviations={data.deviations} />
        </>
      )}
      {data && <StatusSection status={data.status} />}
    </section>
  )
}
