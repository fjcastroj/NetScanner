/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Component tests of add-netflow-v5-input task 9.1 (web-ui delta): sources and
// origins marked, attribution, provisional intervals and the NetFlow receiver
// status. The API is a fetch stub with lab values only; `uplot` is mocked.
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { I18nextProvider } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { Estimate, TrafficStatus, TrafficTop, TrafficUsage } from './api'
import { AppRoutes } from './App'
import { createI18n } from './i18n'
import { provisionalSpans, seriesLabel } from './pages/TrafficPage'

type Opts = { series: { label?: string }[] }
const plots = vi.hoisted(() => ({ made: [] as { opts: Opts; data: unknown[] }[] }))

vi.mock('uplot', () => ({
  default: vi.fn(function (this: unknown, opts: Opts, data: unknown[]) {
    plots.made.push({ opts, data })
    return { destroy: () => undefined }
  }),
}))

const T1 = '2026-12-01T09:00:00+00:00'
const T2 = '2026-12-01T09:01:00+00:00'

function sflowValue(bytes: number): Estimate {
  return {
    bytes, frames: 1000, bits_per_second: (bytes * 8) / 60, samples: 42, min_rate: 256, max_rate: 1024,
    drops: 0, relative_error_95: 0.3, flags: [], origin: 'inferred', method: 'sflow-sample-scaling',
    source: 'sflow', basis: 'sampled',
  }
}  // prettier-ignore

function counted(bytes: number, extra: Partial<Estimate> = {}): Estimate {
  return {
    bytes, frames: bytes / 1000, bits_per_second: (bytes * 8) / 60, samples: 0, flows: 29, min_rate: null,
    max_rate: null, drops: 0, relative_error_95: null, flags: [], origin: 'observed',
    method: 'netflow-exporter-count', source: 'netflow', observed_share: 1,
    parts: [{ basis: 'counted', bytes, frames: bytes / 1000, samples: 0, flows: 29, origin: 'observed',
              method: 'netflow-exporter-count' }],
    ...extra,
  }
}  // prettier-ignore

function mixed(bytes: number, apportioned: number, provisional = false): Estimate {
  return counted(bytes + apportioned, {
    origin: 'inferred', method: 'netflow-uniform-apportioning', observed_share: bytes / (bytes + apportioned),
    flags: ['apportioned'], provisional,
    parts: [
      { basis: 'counted', bytes, frames: 0, samples: 0, flows: 29, origin: 'observed', method: 'netflow-exporter-count' },
      { basis: 'apportioned', bytes: apportioned, frames: 0, samples: 0, flows: 1, origin: 'inferred',
        method: 'netflow-uniform-apportioning' },
    ],
  })
}  // prettier-ignore

const USAGE: TrafficUsage = {
  from: T1,
  to: T2,
  devices: [
    {
      device_id: 1, sys_name: 'lab-sw-01', seconds: 120, source: 'sflow',
      attribution: { origin: 'observed', methods: ['sflow-agent-address'] },
      interfaces: [{
        if_index: 524, interface_id: 11, name: 'ge-0/0/23', in_inventory: true,
        in: sflowValue(42_000_000), out: sflowValue(0),
        intervals: [{ start: T1, seconds: 60, in: sflowValue(21_000_000), out: sflowValue(0), counter: null }],
      }],
    },
    {
      device_id: 3, sys_name: 'srx-01', seconds: 120, source: 'netflow',
      attribution: { origin: 'inferred', methods: ['netflow-port-assignment'] },
      interfaces: [{
        if_index: 509, interface_id: 31, name: 'ge-0/0/0', in_inventory: true,
        in: mixed(540_804, 30_000), out: counted(0),
        intervals: [
          { start: T1, seconds: 60, in: counted(540_804), out: counted(0), counter: null, provisional: false },
          { start: T2, seconds: 60, in: mixed(540_804, 90_000, true), out: counted(0), counter: null,
            provisional: true },
        ],
      }],
    },
  ],
}  // prettier-ignore

const STATUS: TrafficStatus = {
  accepted: [
    { interval_start: T1, device_id: 1, sys_name: 'lab-sw-01', agent_address: '10.99.0.2', datagrams: 10,
      sequence_gaps: 0, source: 'sflow', listen_port: null },
    { interval_start: T1, device_id: 3, sys_name: 'srx-01', agent_address: '10.99.0.13', datagrams: 2,
      sequence_gaps: 0, source: 'netflow', listen_port: 2055, lost_flows: 30, clock_offset_ms: 1500,
      attribution: { method: 'netflow-port-assignment', origin: 'inferred' } },
  ],
  accepted_total: 12,
  drops_by_reason: { unknown_exporter: 3 },
  drops_by_protocol: { 'netflow/5': 3 },
  drops_by_port: { '2056': { unknown_exporter: 3 } },
  assignments: [
    { port: 2055, address: '10.99.0.13', state: 'resolved', device_id: 3, sys_name: 'srx-01', assignment_mismatch: 1 },
  ],
  lost_flows: 30,
}  // prettier-ignore

function top(source: 'sflow' | 'netflow', dimension: 'sender' | 'receiver' | 'protocol'): TrafficTop {
  const value = source === 'netflow' ? counted(540_000) : sflowValue(39_000_000)
  return { dimension, items: [{ key: '192.0.2.10', ...value }], other: null, total_bytes: value.bytes, source }
}

const DEFAULTS: Record<string, unknown> = {
  'GET /api/health': { status: 'ok' },
  'GET /api/auth/session': { username: 'lab-admin', expires_at: '2026-12-01T18:00:00+00:00' },
  'GET /api/status': { authentication: true, admin_exists: true },
  'GET /api/traffic/interfaces': USAGE,
  'GET /api/traffic/status': STATUS,
  'GET /api/traffic/deviations': {
    parameters: { factor: 3, baseline_intervals: 12, min_baseline: 6, min_samples: 30 },
    deviations: [],
    insufficient: [
      { device_id: 3, sys_name: 'srx-01', dimension: 'sender', key: '192.0.2.10', interval_start: T2,
        bytes: 5_400_000, samples: 0, source: 'netflow', reason: 'provisional' },
    ],
  },
}  // prettier-ignore

function stubApi() {
  const calls: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string) => {
      calls.push(url)
      const [path, search] = url.split('?')
      let body = DEFAULTS[`GET ${path}`]
      if (path === '/api/traffic/top') {
        const params = new URLSearchParams(search)
        body = top((params.get('source') ?? 'sflow') as 'sflow', params.get('dimension') as 'sender')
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
  for (let n = 0; n < 4; n++) await act(async () => {})
}

beforeEach(() => {
  localStorage.clear()
  plots.made.length = 0
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('traffic page with NetFlow', () => {
  it('asks for the NetFlow tops only because NetFlow was received', async () => {
    const calls = stubApi()
    await renderTraffic('en')
    const tops = calls.filter((c) => c.startsWith('/api/traffic/top'))
    expect(tops).toHaveLength(6)
    expect(tops.filter((c) => c.includes('source=netflow'))).toHaveLength(3)
    expect(screen.getByTestId('top-sender')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'Top senders (NetFlow)' })).toBeTruthy()
  })

  it('marks the source and the origin of every value', async () => {
    stubApi()
    await renderTraffic('en')
    const sflowRow = screen.getByTestId('usage-1:524')
    expect(within(sflowRow).getAllByText('sFlow').length).toBeGreaterThan(0)
    expect(within(sflowRow).getAllByText('estimated').length).toBeGreaterThan(0)
    const netflowRow = screen.getByTestId('usage-netflow-3:509')
    const inbound = within(netflowRow).getAllByRole('cell')[2]
    expect(within(inbound).getByText('NetFlow')).toBeTruthy()
    expect(within(inbound).getByText('estimated')).toBeTruthy()
    expect(within(inbound).getByTestId('observed-share').textContent).toBe('94.7% observed')
    expect(within(inbound).getByText('spread over intervals', { selector: '.badge' })).toBeTruthy()
    const parts = within(inbound).getByTestId('value-parts')
    expect(within(parts).getAllByRole('listitem')).toHaveLength(2)
    const outbound = within(netflowRow).getAllByRole('cell')[3]
    expect(within(outbound).getByText('observed')).toBeTruthy()
    expect(within(outbound).queryByText('estimated')).toBeNull()
    expect(within(netflowRow).getByTestId('attribution').textContent).toBe(
      'Attributed: by its port (inferred)',
    )
    const netflowTop = screen.getByTestId('top-netflow-sender')
    expect(within(netflowTop).getByText('observed')).toBeTruthy()
  })

  it('marks provisional intervals in the chart and its table', async () => {
    stubApi()
    await renderTraffic('en')
    fireEvent.click(within(screen.getByTestId('usage-netflow-3:509')).getByRole('button', { name: 'Show' }))
    await vi.waitFor(() => expect(plots.made.length).toBeGreaterThan(0))
    const plot = plots.made[plots.made.length - 1]
    expect(plot.opts.series.slice(1).map((s) => s.label)).toEqual([
      'NetFlow in', 'NetFlow out', 'Counter in', 'Counter out',
    ])  // prettier-ignore
    expect(screen.getByText('Lines: NetFlow bytes per interval. Shaded intervals are provisional.')).toBeTruthy()
    const table = screen.getByTestId('chart-table')
    const provisional = within(table).getByTestId('point-provisional')
    expect(within(provisional).getAllByText('provisional').length).toBeGreaterThan(0)
    const start = Date.parse(T2) / 1000
    expect(provisionalSpans(USAGE.devices[1].interfaces[0].intervals)).toEqual([[start, start + 60]])
    expect(seriesLabel('counter_in', 'netflow')).toBe('counter_in')
  })

  it('shows the NetFlow receiver status', async () => {
    stubApi()
    await renderTraffic('en')
    const status = screen.getByTestId('receiver-status')
    const exporter = within(status).getByTestId('sender-netflow')
    expect(within(exporter).getByText('2055')).toBeTruthy()
    expect(within(exporter).getByTestId('lost-flows').textContent).toBe('30')
    expect(within(exporter).getByText('1.5 s')).toBeTruthy()
    expect(within(exporter).getByText('Attributed: by its port (inferred)')).toBeTruthy()
    const assignment = within(status).getByTestId('assignment-2055')
    expect(within(assignment).getByText('resolved')).toBeTruthy()
    expect(within(assignment).getByText('srx-01')).toBeTruthy()
    expect(within(status).getByTestId('port-drop-2056-unknown_exporter').textContent).toContain(
      'exporter not identified (port not assigned, or no device holds its address)',
    )
  })

  it('lists a provisional interval as insufficient', async () => {
    stubApi()
    await renderTraffic('en')
    const row = within(screen.getByTestId('insufficient')).getByTestId('insufficient-row')
    expect(within(row).getByText('the interval is still provisional')).toBeTruthy()
    expect(within(row).getByText('NetFlow')).toBeTruthy()
  })

  it('speaks Spanish', async () => {
    stubApi()
    await renderTraffic('es')
    const netflowRow = screen.getByTestId('usage-netflow-3:509')
    expect(within(netflowRow).getByTestId('attribution').textContent).toBe(
      'Atribución: por su puerto (inferida)',
    )
    expect(within(netflowRow).getAllByText('observado').length).toBeGreaterThan(0)
    expect(screen.getByRole('heading', { name: 'Asignación de puertos NetFlow' })).toBeTruthy()
  })
})
