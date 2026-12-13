/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Component tests of add-sflow-analysis task 5.3 (web-ui delta, RF-26, RF-27).
// The API is a fetch stub with lab values only, and `uplot` is mocked: jsdom
// has no canvas, so the tests check the data the page gives it.
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { I18nextProvider } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { Estimate, TrafficDeviations, TrafficStatus, TrafficTop, TrafficUsage } from './api'
import { AppRoutes } from './App'
import { createI18n } from './i18n'
import { chartSeries } from './pages/TrafficPage'

type Opts = {
  series: { label?: string; value?: (u: unknown, v: number | null) => string }[]
  axes: { values: (u: unknown, v: number[]) => string[] }[]
}
const plots = vi.hoisted(() => ({ made: [] as { opts: Opts; data: unknown[] }[] }))

vi.mock('uplot', () => ({
  default: vi.fn(function (this: unknown, opts: Opts, data: unknown[]) {
    plots.made.push({ opts, data })
    return { destroy: () => undefined }
  }),
}))

const T1 = '2026-12-01T09:00:00+00:00'
const T2 = '2026-12-01T09:01:00+00:00'

function estimate(bytes: number, samples = 42, extra: Partial<Estimate> = {}): Estimate {
  return {
    bytes, frames: samples * 640, bits_per_second: (bytes * 8) / 60, samples, min_rate: 256, max_rate: 1024,
    drops: 0, relative_error_95: 0.31, flags: [], origin: 'inferred', method: 'sflow-sample-scaling', ...extra,
  }
}  // prettier-ignore

const USAGE: TrafficUsage = {
  from: T1,
  to: T2,
  devices: [
    {
      device_id: 1,
      sys_name: 'lab-sw-01',
      seconds: 120,
      interfaces: [
        {
          if_index: 524, interface_id: 11, name: 'ge-0/0/23', in_inventory: true,
          in: estimate(42_897_408, 84), out: estimate(0, 0, { min_rate: null, max_rate: null, relative_error_95: null }),
          intervals: [
            { start: T1, seconds: 60, in: estimate(21_448_704), out: estimate(0, 0), counter: null },
            {
              start: T2, seconds: 60, in: estimate(21_448_704), out: estimate(0, 0),
              counter: {
                in: { bits_per_second: 2_859_827.2, origin: 'observed', method: 'counter-delta' },
                out: { bits_per_second: null, reason: 'counter_decrease' },
              },
            },
          ],
        },
        {
          if_index: 4242, interface_id: null, name: null, in_inventory: false,
          in: estimate(1000, 2), out: estimate(0, 0), intervals: [],
        },
      ],
    },
  ],
}  // prettier-ignore

function top(dimension: 'sender' | 'receiver' | 'protocol', keys: [string, number][], other: number): TrafficTop {
  const items = keys.map(([key, bytes]) => ({ key, ...estimate(bytes, 24) }))
  const total = keys.reduce((sum, [, b]) => sum + b, 0) + other
  return { dimension, items, other: other ? estimate(other, 6) : null, total_bytes: total }
}

const DEVIATIONS: TrafficDeviations = {
  parameters: { factor: 3, baseline_intervals: 12, min_baseline: 6, min_samples: 30 },
  deviations: [
    {
      device_id: 1, sys_name: 'lab-sw-01', dimension: 'sender', key: '192.0.2.10', interval_start: T2,
      bytes: 198_190_080, samples: 240, ratio: 10,
      evidence: { factor: 3, mean_bytes: 19_819_008, baseline_intervals: Array(12).fill(T1), samples: 240 },
    },
  ],
  insufficient: [
    {
      device_id: 1, sys_name: 'lab-sw-01', dimension: 'interface', key: '524/in', interval_start: T2,
      bytes: 200_000_000, samples: 12, reason: 'insufficient_samples',
    },
  ],
}  // prettier-ignore

const STATUS: TrafficStatus = {
  accepted: [
    { interval_start: T1, device_id: 1, sys_name: 'lab-sw-01', agent_address: '10.99.0.2', datagrams: 10, sequence_gaps: 0 },
    { interval_start: T2, device_id: 1, sys_name: 'lab-sw-01', agent_address: '10.99.0.2', datagrams: 10, sequence_gaps: 1 },
  ],
  accepted_total: 20,
  drops_by_reason: { unknown_agent: 3, other_protocol: 2 },
  drops_by_protocol: { 'netflow/9': 2 },
}  // prettier-ignore

const EMPTY_STATUS: TrafficStatus = { accepted: [], accepted_total: 0, drops_by_reason: { unknown_agent: 5 }, drops_by_protocol: {} }

const DEFAULTS: Record<string, unknown> = {
  'GET /api/health': { status: 'ok' },
  'GET /api/auth/session': { username: 'lab-admin', expires_at: '2026-12-01T18:00:00+00:00' },
  'GET /api/status': { authentication: true, admin_exists: true },
}

function stubApi(status: TrafficStatus = STATUS) {
  const replies: Record<string, unknown> = {
    'GET /api/traffic/interfaces': status.accepted.length ? USAGE : { from: T1, to: T2, devices: [] },
    'GET /api/traffic/deviations': status.accepted.length ? DEVIATIONS : { ...DEVIATIONS, deviations: [], insufficient: [] },
    'GET /api/traffic/status': status,
  }
  const calls: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string) => {
      calls.push(url)
      const key = `GET ${url.split('?')[0]}`
      let body = replies[key] ?? DEFAULTS[key]
      if (key === 'GET /api/traffic/top') {
        const dimension = new URLSearchParams(url.split('?')[1]).get('dimension') as 'sender'
        body = {
          sender: top('sender', [['192.0.2.10', 39_638_016], ['192.0.2.11', 2_476_032]], 783_360),
          receiver: top('receiver', [['198.51.100.20', 39_638_016]], 0),
          protocol: top('protocol', [['tcp/443', 39_638_016], ['udp/53', 2_476_032], ['icmp', 783_360]], 0),
        }[dimension]
      }
      if (body === undefined) return Promise.resolve(new Response('{}', { status: 404 }))
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))
    }),
  )
  return calls
}

async function renderTraffic(language: string) {
  localStorage.setItem('netscanner.language', language)
  render(
    <I18nextProvider i18n={createI18n()}>
      <MemoryRouter initialEntries={['/traffic']}>
        <AppRoutes />
      </MemoryRouter>
    </I18nextProvider>,
  )
  await act(async () => {})
  await act(async () => {})
}

beforeEach(() => {
  localStorage.clear()
  plots.made.length = 0
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('traffic page', () => {
  it('is in the navigation and asks every view for the same range', async () => {
    const calls = stubApi()
    await renderTraffic('en')
    expect(screen.getByRole('link', { name: 'Traffic' })).toBeTruthy()
    const traffic = calls.filter((c) => c.startsWith('/api/traffic/'))
    expect(traffic).toHaveLength(6)
    const ranges = new Set(traffic.map((c) => {
      const p = new URLSearchParams(c.split('?')[1])
      return `${p.get('from')}|${p.get('to')}`
    }))  // prettier-ignore
    expect(ranges.size).toBe(1)
  })

  it('marks every top value as estimated, with samples and rates on demand', async () => {
    stubApi()
    await renderTraffic('en')
    const senders = screen.getByTestId('top-sender')
    const values = within(senders).getAllByTestId('top-value')
    expect(values).toHaveLength(3) // two senders and "other"
    for (const cell of values) {
      expect(within(cell).getByText('estimated')).toBeTruthy()
      expect(within(cell).getByText('Samples')).toBeTruthy()
      expect(within(cell).getByText('Sampling rates')).toBeTruthy()
    }
    expect(within(values[0]).getByText('1:256 – 1:1024')).toBeTruthy()
    expect(within(senders).getByText('other')).toBeTruthy()
    expect(within(senders).getAllByText('92.4%').length).toBe(1)
  })

  it('charts an interface and lists the same points in a table', async () => {
    stubApi()
    await renderTraffic('en')
    const row = screen.getByTestId('usage-1:524')
    expect(within(row).getAllByText('estimated').length).toBeGreaterThan(0)
    // The interface name keeps to one line (.if-name, white-space: nowrap).
    expect(within(row).getByText('ge-0/0/23').className).toBe('if-name')
    expect(within(screen.getByTestId('usage-1:4242')).getByText('not in the inventory')).toBeTruthy()
    fireEvent.click(within(row).getByRole('button', { name: 'Show' }))
    await vi.waitFor(() => expect(plots.made.length).toBeGreaterThan(0))
    const plot = plots.made[plots.made.length - 1]
    expect(plot.opts.series.slice(1).map((s) => s.label)).toEqual([
      'Estimated in', 'Estimated out', 'Counter in', 'Counter out',
    ])  // prettier-ignore
    const { xs, series } = chartSeries(USAGE.devices[0].interfaces[0].intervals)
    expect(plot.data).toEqual([xs, ...series.map((s) => s.values)])
    expect(plot.data[3]).toEqual([null, 2_859_827.2])
    // Times, rates and the legend come from the page's language, not from uPlot.
    const at = Date.parse(T2) / 1000
    const clock = new Intl.DateTimeFormat('en', { hour: '2-digit', minute: '2-digit' })
    expect(plot.opts.series[0].label).toBe('Interval')
    expect(plot.opts.axes[0].values(null, [at])).toEqual([clock.format(new Date(at * 1000))])
    expect(plot.opts.series[0].value?.(null, at)).toBe(clock.format(new Date(at * 1000)))
    expect(plot.opts.series[3].value?.(null, 2_859_827.2)).toBe('2.86 Mbit/s')
    expect(plot.opts.series[3].value?.(null, null)).toBe('—')
    // The points are the accessible alternative to the chart, in a native
    // disclosure closed by default.
    const points = screen.getByTestId('chart-points') as HTMLDetailsElement
    expect(points.tagName).toBe('DETAILS')
    expect(points.open).toBe(false)
    const summary = points.querySelector('summary')
    expect(summary?.textContent).toBe('Show the points of the chart (2)')
    expect(summary?.parentElement).toBe(points)
    fireEvent.click(summary as HTMLElement)
    expect(points.open).toBe(true)
    const table = within(points).getByTestId('chart-table')
    expect(within(table).getAllByRole('row')).toHaveLength(3)
    expect(within(table).getAllByText('2.86 Mbit/s')).toHaveLength(3)
    expect(within(table).getAllByText('observed')).toHaveLength(1)
    expect(within(table).getByText('counter decreased: no rate')).toBeTruthy()
  })

  it('separates reliable deviations from insufficient ones', async () => {
    stubApi()
    await renderTraffic('en')
    const section = screen.getByTestId('deviations')
    const reliable = within(section).getByTestId('reliable')
    const deviation = within(reliable).getByTestId('deviation')
    expect(within(deviation).getByText('192.0.2.10')).toBeTruthy()
    expect(within(deviation).getByText('factor 3')).toBeTruthy()
    expect(within(deviation).getByText('19.8 MB')).toBeTruthy()
    expect(within(deviation).getByText('12 intervals')).toBeTruthy()
    const insufficient = within(section).getByTestId('insufficient')
    expect(within(insufficient).getByText('too few samples in the interval')).toBeTruthy()
    expect(within(insufficient).getByText('ifIndex 524 (in)')).toBeTruthy()
    expect(within(reliable).queryByText('ifIndex 524 (in)')).toBeNull()
  })

  it('shows the receiver status with drops per reason and protocol', async () => {
    stubApi()
    await renderTraffic('en')
    const status = screen.getByTestId('receiver-status')
    expect(within(status).getByTestId('accepted-total').textContent).toBe('20 datagrams accepted in this range.')
    expect(within(status).getByText('10.99.0.2')).toBeTruthy()
    expect(within(screen.getByTestId('drop-unknown_agent')).getByText('agent address not in the inventory')).toBeTruthy()
    expect(within(screen.getByTestId('drop-protocol-netflow/9')).getByText('of them, netflow/9')).toBeTruthy()
  })

  it('says that no flow data was received, not that there was no traffic', async () => {
    stubApi(EMPTY_STATUS)
    await renderTraffic('en')
    expect(screen.getByTestId('no-data').textContent).toContain('No flow data (sFlow or NetFlow) was received')
    expect(screen.queryByTestId('usage')).toBeNull()
    expect(screen.getByTestId('receiver-status')).toBeTruthy()
    expect(screen.getByTestId('drop-unknown_agent')).toBeTruthy()
  })

  it('changes texts, marks and units with the language', async () => {
    stubApi()
    await renderTraffic('es')
    expect(screen.getByRole('heading', { name: 'Análisis de tráfico' })).toBeTruthy()
    const senders = screen.getByTestId('top-sender')
    expect(within(senders).getAllByText('estimado').length).toBe(3)
    expect(within(senders).getByText('otros')).toBeTruthy()
    expect(within(screen.getByTestId('usage-1:524')).getByText('5,72 Mbit/s')).toBeTruthy()
    expect(screen.getByTestId('accepted-total').textContent).toBe('20 datagramas aceptados en este intervalo.')
  })

  it('names the closed points of the chart in Spanish and opens them from the keyboard focus', async () => {
    stubApi()
    await renderTraffic('es')
    fireEvent.click(within(screen.getByTestId('usage-1:524')).getByRole('button', { name: 'Ver' }))
    await vi.waitFor(() => expect(plots.made.length).toBeGreaterThan(0))
    const points = screen.getByTestId('chart-points') as HTMLDetailsElement
    expect(points.open).toBe(false)
    const summary = points.querySelector('summary') as HTMLElement
    expect(summary.textContent).toBe('Ver los puntos de la gráfica (2)')
    // A summary is focusable without a tabindex; the browser opens it with
    // Enter or Space (checked in the browser by scripts/ui_walkthrough.py).
    expect(summary.hasAttribute('tabindex')).toBe(false)
    summary.focus()
    expect(document.activeElement).toBe(summary)
    expect(screen.getByTestId('traffic-chart').getAttribute('aria-label')).toContain(
      '«Ver los puntos de la gráfica», debajo',
    )
  })
})
