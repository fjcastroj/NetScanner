/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Component tests of add-interface-polling task 7.1 (web-ui delta, RF-07). The
// API is a fetch stub with lab values only: lab-sw-01 (64-bit, observed) and
// lab-sw-02 (32-bit at 1 Gbit/s, inferred and unreliable).
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { I18nextProvider } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { MonitoredInterface, Monitoring, OctetRate, RatePoint, Value } from './api'
import { AppRoutes } from './App'
import { createI18n } from './i18n'
import en from './locales/en.json'
import es from './locales/es.json'
import { formatBitRate, REFRESH_MS } from './pages/MonitoringPage'

type Reply = { status?: number; body: unknown } | ((init?: RequestInit) => { status?: number; body: unknown })
type Calls = { url: string; init?: RequestInit }[]

const DEFAULTS: Record<string, Reply> = {
  'GET /api/health': { body: { status: 'ok' } },
  'GET /api/auth/session': { body: { username: 'lab-admin', expires_at: '2026-11-29T18:00:00+00:00' } },
  'GET /api/status': { body: { authentication: true, admin_exists: true } },
}

function stubApi(routes: Record<string, Reply>): Calls {
  const calls: Calls = []
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string, init?: RequestInit) => {
      calls.push({ url, init })
      const key = `${init?.method ?? 'GET'} ${url.split('?')[0]}`
      const route = routes[key] ?? DEFAULTS[key]
      if (route === undefined) return Promise.resolve(new Response('{}', { status: 404 }))
      const { status = 200, body } = typeof route === 'function' ? route(init) : route
      return Promise.resolve(new Response(JSON.stringify(body), { status }))
    }),
  )
  return calls
}

async function renderAt(path: string, language = 'es') {
  localStorage.setItem('netscanner.language', language)
  render(
    <I18nextProvider i18n={createI18n()}>
      <MemoryRouter initialEntries={[path]}>
        <AppRoutes />
      </MemoryRouter>
    </I18nextProvider>,
  )
  await act(async () => {})
}

beforeEach(() => localStorage.clear())
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

// --- Lab values -------------------------------------------------------------

const SW1_UPLINK = 11 // lab-sw-01 ge-0/0/23, ifIndex 524
const SW2_PORT1 = 30 // lab-sw-02 port1, ifIndex 1

function octets(bps: number | null, extra: Partial<OctetRate> = {}): OctetRate {
  return { bits_per_second: bps, increment: null, origin: 'observed', method: 'counter-delta', flags: [], reason: null, ...extra }
}

const EVENTS = { increment: 0, per_second: 0, origin: 'inferred' as const, method: 'counter32-minimum-increment', flags: [], reason: null }

function point(inOctets: OctetRate, flags: string[] = [], outOctets: OctetRate = octets(0)): RatePoint {
  return {
    start: '2026-11-29T10:00:00+00:00',
    end: '2026-11-29T10:01:00+00:00',
    interval_s: 60,
    in_octets: inOctets,
    out_octets: outOctets,
    in_errors: EVENTS,
    out_errors: EVENTS,
    in_discards: EVENTS,
    out_discards: EVENTS,
    flags,
  }
}

function monitored(interfaceId: number, extra: Partial<MonitoredInterface> = {}): MonitoredInterface {
  return {
    selection_id: interfaceId,
    interface_id: interfaceId,
    device_id: 2,
    device_name: 'lab-sw-01',
    if_index: 524,
    if_name: 'ge-0/0/23',
    if_descr: 'ge-0/0/23',
    speed_bps: 1_000_000_000,
    counter_width: 64,
    latest_sample_at: '2026-11-29T10:01:00+00:00',
    sample_age_s: 20,
    status: 'current',
    latest_rates: point(octets(10_000_000)),
    latest_rate_gap: null,
    latest_query: { outcome: 'ok', error_category: null, started_at: '2026-11-29T10:01:00+00:00' },
    ...extra,
  }
}

const SW2_INFERRED = monitored(SW2_PORT1, {
  device_id: 3,
  device_name: 'lab-sw-02',
  if_index: 1,
  if_name: null,
  if_descr: 'port1',
  counter_width: 32,
  latest_rates: point(
    octets(199_970_000, { origin: 'inferred', method: 'counter32-minimum-increment', flags: ['unreliable'] }),
    ['discontinuity_unknown'],
  ),
})

function listOf(items: MonitoredInterface[], overruns = 0, max = 2): Monitoring {
  return { items, consecutive_overruns: overruns, max_interfaces: max }
}

function value(v: unknown): Value {
  return { value: v, state: 'value', origin: 'observed', method: null, source: 'IF-MIB::ifXTable', query_id: 1, run_id: 1, seen_at: '2026-11-29T09:00:00+00:00', age_seconds: 60, stale: false }
}

const GROUP = { first_seen_at: '', last_seen_at: '', stale: false, presence: 'present', source: 'IF-MIB::ifTable' }
const LAB_SW_01 = {
  id: 2,
  groups: {
    system: { ...GROUP, source: 'SNMPv2-MIB::system', fields: { sys_name: value('lab-sw-01') } },
    chassis: null,
    vendor: null,
    model: null,
  },
  addresses: [],
  interfaces: [524, 525].map((ifIndex, n) => ({
    id: SW1_UPLINK + n,
    if_index: ifIndex,
    groups: {
      base: { ...GROUP, fields: { if_descr: value(`ge-0/0/${23 + n}`) } },
      ext: { ...GROUP, source: 'IF-MIB::ifXTable', fields: { if_name: value(`ge-0/0/${23 + n}`) } },
    },
  })),
}

function body(init?: RequestInit): unknown {
  return JSON.parse(String(init?.body))
}

// --- Device detail switch ---------------------------------------------------

describe('monitoring switch in the device detail', () => {
  it('switches monitoring on, and the interface then appears in the monitoring page', async () => {
    let selected: MonitoredInterface[] = []
    const calls = stubApi({
      'GET /api/devices/2': { body: LAB_SW_01 },
      'GET /api/monitoring': () => ({ body: listOf(selected) }),
      [`PUT /api/interfaces/${SW1_UPLINK}/monitoring`]: (init) => {
        selected = [monitored(SW1_UPLINK, { status: 'no_sample', latest_sample_at: null, sample_age_s: null, latest_rates: null })]
        return { body: { interface_id: SW1_UPLINK, ...(body(init) as object) } }
      },
    })
    await renderAt('/devices/2', 'en')
    const toggle = screen.getByRole('switch', { name: 'Monitor ge-0/0/23' }) as HTMLInputElement
    expect(toggle.checked).toBe(false)
    await act(async () => {
      fireEvent.click(toggle)
    })
    expect(toggle.checked).toBe(true)
    const put = calls.find((c) => c.init?.method === 'PUT')!
    expect(put.url).toBe(`/api/interfaces/${SW1_UPLINK}/monitoring`)
    expect(body(put.init)).toEqual({ monitored: true })
    expect((put.init?.headers as Record<string, string>)['X-NetScanner-Request']).toBe('1')

    cleanup()
    await renderAt('/monitoring', 'en')
    const row = screen.getByTestId(`monitored-${SW1_UPLINK}`)
    // The interface name keeps to one line (.if-name, white-space: nowrap).
    expect(within(row).getByText('ge-0/0/23').className).toBe('if-name')
    expect(within(row).getByTestId('status').textContent).toBe(en.monitoring.status.no_sample)
  })

  it('switches monitoring off', async () => {
    let selected = [monitored(SW1_UPLINK)]
    const calls = stubApi({
      'GET /api/devices/2': { body: LAB_SW_01 },
      'GET /api/monitoring': () => ({ body: listOf(selected) }),
      [`PUT /api/interfaces/${SW1_UPLINK}/monitoring`]: (init) => {
        selected = []
        return { body: { interface_id: SW1_UPLINK, ...(body(init) as object) } }
      },
    })
    await renderAt('/devices/2', 'es')
    const toggle = screen.getByRole('switch', { name: 'Monitorizar ge-0/0/23' }) as HTMLInputElement
    expect(toggle.checked).toBe(true)
    await act(async () => {
      fireEvent.click(toggle)
    })
    expect(toggle.checked).toBe(false)
    expect(body(calls.find((c) => c.init?.method === 'PUT')!.init)).toEqual({ monitored: false })
  })

  for (const [language, texts] of [
    ['es', es],
    ['en', en],
  ] as const) {
    it(`turns the switch back off with the maximum on monitor_limit (${language})`, async () => {
      stubApi({
        'GET /api/devices/2': { body: LAB_SW_01 },
        'GET /api/monitoring': { body: listOf([monitored(40), monitored(41)], 0, 2) },
        [`PUT /api/interfaces/${SW1_UPLINK}/monitoring`]: {
          status: 422,
          body: { detail: [{ field: 'monitored', reason: 'monitor_limit' }] },
        },
      })
      await renderAt('/devices/2', language)
      const toggle = screen.getAllByRole('switch')[0] as HTMLInputElement
      await act(async () => {
        fireEvent.click(toggle)
      })
      expect(toggle.checked).toBe(false)
      expect(screen.getByRole('alert').textContent).toBe(texts.device.monitor_limit.replace('{{max}}', '2'))
    })
  }
})

// --- Monitoring page ----------------------------------------------------------

describe('monitoring page', () => {
  it('marks an inferred, unreliable rate and shows its method and reason on demand', async () => {
    stubApi({ 'GET /api/monitoring': { body: listOf([monitored(SW1_UPLINK), SW2_INFERRED]) } })
    await renderAt('/monitoring', 'en')

    const observed = screen.getByTestId(`monitored-${SW1_UPLINK}`)
    const fast = within(observed).getByTestId('rate-in')
    expect(fast.textContent).toContain('10 Mbit/s')
    expect(within(fast).getByText(en.provenance.observed)).toBeTruthy()
    expect(within(fast).queryByText(en.monitoring.flags.unreliable)).toBeNull()

    const inferred = within(screen.getByTestId(`monitored-${SW2_PORT1}`)).getByTestId('rate-in')
    expect(inferred.textContent).toContain('200 Mbit/s')
    expect(within(inferred).getByText(en.provenance.inferred)).toBeTruthy()
    expect(within(inferred).getByText(en.monitoring.flags.unreliable)).toBeTruthy()
    const details = inferred.querySelector('details') as HTMLDetailsElement
    expect(details.open).toBe(false) // on demand
    fireEvent.click(within(inferred).getByText(en.monitoring.details))
    expect(within(details).getByText('counter32-minimum-increment')).toBeTruthy()
    expect(details.textContent).toContain(en.monitoring.methods['counter32-minimum-increment'])
    expect(details.textContent).toContain(en.monitoring.method_reasons['counter32-minimum-increment'])
  })

  it('shows not_current and no_sample with the latest sample time instead of a rate', async () => {
    const old = monitored(SW1_UPLINK, { status: 'not_current', latest_sample_at: '2026-11-29T09:40:00+00:00', sample_age_s: 1_260 })
    const none = monitored(SW1_UPLINK + 1, { if_index: 525, if_name: 'ge-0/0/24', status: 'no_sample', latest_sample_at: null, sample_age_s: null, latest_rates: null })
    stubApi({ 'GET /api/monitoring': { body: listOf([old, none]) } })
    await renderAt('/monitoring', 'es')

    const stale = screen.getByTestId(`monitored-${SW1_UPLINK}`)
    expect(within(stale).getByTestId('status').textContent).toBe(es.monitoring.status.not_current)
    // refresh-ui-style D4: the word, with a warning mark whose icon is hidden.
    const staleMark = within(stale).getByTestId('status').querySelector('.status-mark')!
    expect(staleMark.classList.contains('status-mark-warning')).toBe(true)
    expect(staleMark.querySelector('svg')?.getAttribute('aria-hidden')).toBe('true')
    expect(within(stale).getByTestId('latest-sample').textContent).toContain(
      new Date('2026-11-29T09:40:00+00:00').toLocaleString('es'),
    )
    expect(within(stale).getByTestId('latest-sample').textContent).toContain('hace 21 minutos')
    expect(within(stale).getByTestId('no-rate').textContent).toBe(es.monitoring.no_rate.not_current)
    expect(within(stale).queryByTestId('rate-in')).toBeNull() // the old rate is not shown

    const empty = screen.getByTestId(`monitored-${SW1_UPLINK + 1}`)
    expect(within(empty).getByTestId('status').textContent).toBe(es.monitoring.status.no_sample)
    expect(within(empty).getByTestId('status').querySelector('.status-mark-nodata')).not.toBeNull()
    expect(within(empty).getByTestId('latest-sample').textContent).toBe(es.monitoring.never)
    expect(within(empty).getByTestId('no-rate').textContent).toBe(es.monitoring.no_rate.no_sample)
  })

  for (const [language, texts] of [
    ['es', es],
    ['en', en],
  ] as const) {
    it(`tells apart a gap, no pair yet, not_current and no_sample (${language})`, async () => {
      const restarted = monitored(SW1_UPLINK, {
        latest_rates: null,
        latest_rate_gap: { reason: 'agent_restart', start: '2026-11-29T10:00:00+00:00', end: '2026-11-29T10:01:00+00:00' },
      })
      const single = monitored(SW1_UPLINK + 1, { if_index: 525, if_name: 'ge-0/0/24', latest_rates: null })
      const old = monitored(SW2_PORT1, { status: 'not_current', sample_age_s: 1_260, latest_rates: null })
      const none = monitored(40, { status: 'no_sample', latest_sample_at: null, sample_age_s: null, latest_rates: null })
      stubApi({ 'GET /api/monitoring': { body: listOf([restarted, single, old, none], 0, 4) } })
      await renderAt('/monitoring', language)
      const reason = (id: number) =>
        within(screen.getByTestId(`monitored-${id}`)).getByTestId('no-rate').textContent
      expect(reason(SW1_UPLINK)).toBe(
        texts.monitoring.no_rate.gap.replace('{{reason}}', texts.monitoring.gap_reasons.agent_restart),
      )
      expect(reason(SW1_UPLINK)).not.toContain('agent_restart')
      expect(reason(SW1_UPLINK + 1)).toBe(texts.monitoring.no_rate_yet)
      expect(reason(SW2_PORT1)).toBe(texts.monitoring.no_rate.not_current)
      expect(reason(40)).toBe(texts.monitoring.no_rate.no_sample)
      expect(screen.queryByTestId('rate-in')).toBeNull()
    })
  }

  it('refreshes every 30 seconds without reloading the page', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false })
    let reads = 0
    stubApi({
      'GET /api/monitoring': () => {
        reads += 1
        return { body: listOf([monitored(SW1_UPLINK, { latest_rates: point(octets(reads * 1_000_000)) })]) }
      },
    })
    await renderAt('/monitoring', 'en')
    await act(async () => {})
    const rate = () => screen.getByTestId('rate-in').textContent
    expect(rate()).toContain('1 Mbit/s')
    await act(async () => {
      await vi.advanceTimersByTimeAsync(REFRESH_MS - 1)
    })
    expect(rate()).toContain('1 Mbit/s')
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1)
    })
    expect(rate()).toContain('2 Mbit/s')
    expect(reads).toBe(2)
  })

  for (const [language, texts] of [
    ['es', es],
    ['en', en],
  ] as const) {
    it(`shows the consecutive overrun cycles only when there are any (${language})`, async () => {
      stubApi({ 'GET /api/monitoring': { body: listOf([monitored(SW1_UPLINK)], 3) } })
      await renderAt('/monitoring', language)
      expect(screen.getByTestId('overruns').textContent).toBe(texts.monitoring.overruns.replace('{{count}}', '3'))
      cleanup()
      stubApi({ 'GET /api/monitoring': { body: listOf([monitored(SW1_UPLINK)], 0) } })
      await renderAt('/monitoring', language)
      expect(screen.queryByTestId('overruns')).toBeNull()
      expect(screen.getByTestId('monitored-count').textContent).toBe(
        texts.monitoring.count.replace('{{count}}', '1').replace('{{max}}', '2'),
      )
    })

    it(`shows restart and discontinuity flags with readable text, not their names (${language})`, async () => {
      const flags = ['mapping_not_verified', 'mapping_changed', 'discontinuity_unknown'] as const
      stubApi({
        'GET /api/monitoring': {
          body: listOf([monitored(SW1_UPLINK, { latest_rates: point(octets(10_000_000), [...flags]) })]),
        },
      })
      await renderAt('/monitoring', language)
      const cell = screen.getByTestId('flags')
      for (const flag of flags) {
        expect(within(cell).getByText(texts.monitoring.flags[flag])).toBeTruthy()
        expect(cell.textContent).not.toContain(flag)
      }
    })
  }
})

describe('bit rate format', () => {
  it('uses three significant digits and the largest fitting prefix', () => {
    expect(formatBitRate(199_970_000, 'en')).toBe('200 Mbit/s')
    expect(formatBitRate(10_000_000, 'en')).toBe('10 Mbit/s')
    expect(formatBitRate(1_000_000_000, 'es')).toBe('1 Gbit/s')
    expect(formatBitRate(2_500, 'es')).toBe('2,5 kbit/s')
    expect(formatBitRate(0, 'en')).toBe('0 bit/s')
  })
})
