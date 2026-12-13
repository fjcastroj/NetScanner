/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Component tests of add-host-location tasks 9.1 and 9.2 (web-ui delta, RF-14
// RF-15 RF-22 RF-29), in both languages. The API is a fetch stub with lab
// switch names and documentation addresses only (RFC 5737, RFC 3849 and the
// RFC 7042 documentation MAC block); the cases the lab cannot produce, such
// as a port not checked against the interface stack, are built for the test.
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { I18nextProvider } from 'react-i18next'
import { BrowserRouter, MemoryRouter, useLocation } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type {
  DeviceHostPort,
  DeviceHosts,
  HostCandidate,
  HostDetail,
  HostItem,
  HostSighting,
  NeighborTable,
  PortRoleInfo,
} from './api'
import { AppRoutes } from './App'
import { createI18n } from './i18n'
import en from './locales/en.json'
import es from './locales/es.json'
import { isHostQuery, uniqueAddresses } from './pages/HostsPage'

type Reply = { status?: number; body: unknown }
type Route = Reply | ((body: Record<string, unknown> | undefined) => Reply)
type Call = { method: string; url: string; body: string | undefined }

const DEFAULTS: Record<string, Route> = {
  'GET /api/health': { body: { status: 'ok' } },
  'GET /api/auth/session': { body: { username: 'lab-admin', expires_at: '2026-11-30T18:00:00+00:00' } },
  'GET /api/status': { body: { authentication: true, admin_exists: true } },
  'GET /api/monitoring': { body: { items: [], consecutive_overruns: 0, max_interfaces: 100 } },
  'GET /api/devices/2/neighbors': { body: { device_id: 2, tables: {}, items: [] } },
  'GET /api/devices/3/neighbors': { body: { device_id: 3, tables: {}, items: [] } },
  'GET /api/devices/4/neighbors': { body: { device_id: 4, tables: {}, items: [] } },
}

let calls: Call[] = []

function stubApi(routes: Record<string, Route>) {
  calls = []
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET'
      const body = typeof init?.body === 'string' ? init.body : undefined
      calls.push({ method, url, body })
      const route = routes[`${method} ${url.split('?')[0]}`] ?? DEFAULTS[`${method} ${url.split('?')[0]}`]
      if (route === undefined) return Promise.resolve(new Response('{}', { status: 404 }))
      const reply = typeof route === 'function' ? route(body ? JSON.parse(body) : undefined) : route
      return Promise.resolve(new Response(JSON.stringify(reply.body), { status: reply.status ?? 200 }))
    }),
  )
}

function LocationProbe() {
  const location = useLocation()
  return <output data-testid="url">{`${location.pathname}${location.search}${location.hash}`}</output>
}

async function renderAt(path: string, language: string) {
  localStorage.setItem('netscanner.language', language)
  render(
    <I18nextProvider i18n={createI18n()}>
      <MemoryRouter initialEntries={[path]}>
        <AppRoutes />
        <LocationProbe />
      </MemoryRouter>
    </I18nextProvider>,
  )
  await act(async () => {})
}

async function settle() {
  await act(async () => {})
}

beforeEach(() => localStorage.clear())
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

function fill(template: string, values: Record<string, string>): string {
  return template.replace(/{{(\w+)}}/g, (_, key: string) => values[key])
}

const LANGUAGES = [
  ['es', es],
  ['en', en],
] as const

// --- Lab values -------------------------------------------------------------

const SW1 = 2
const SW2 = 3
const SW3 = 4
const RUN = 7
const NOW = Date.now()
const RECENT = new Date(NOW - 120_000).toISOString()
const OLD = new Date(NOW - 3 * 86_400_000).toISOString()

const MAC_A = '00:00:5e:00:53:a1'
const MAC_B = '00:00:5e:00:53:b2'
const MAC_C = '00:00:5e:00:53:c3'
const IP_A = '192.0.2.61'

function source(table: string, device: number, name: string, at = RECENT) {
  return {
    table,
    record_id: 10,
    device_id: device,
    device: name,
    mib_object: table === 'ip_mac_entries' ? 'IP-MIB::ipNetToPhysicalTable' : 'Q-BRIDGE-MIB::dot1qTpFdbTable',
    query_id: 40,
    first_seen_at: at,
    last_seen_at: at,
    present: true,
    stale: false,
    origin: 'observed' as const,
    method: null,
  }
}

function candidate(device: number, name: string, port: string, extra: Partial<HostCandidate> = {}): HostCandidate {
  return {
    device_id: device,
    device_name: name,
    port_interface_id: 100 + device,
    port_name: port,
    bridge_port: 2,
    role: 'access',
    vlans: [10],
    last_seen_at: RECENT,
    entry_ids: [50],
    unconfirmed: false,
    reason: null,
    ...extra,
  }
}

function host(mac: string, kind: HostItem['location']['kind'], candidates: HostCandidate[], extra: Partial<HostItem> = {}): HostItem {
  return {
    mac,
    addresses: [{ address: IP_A, current: true, stale: false, origin: 'observed', source: source('ip_mac_entries', 1, 'lab-dev-01') }],
    vlans: [{ vlan_id: 10, origin: 'observed', source: source('fdb_entries', SW1, 'lab-sw-01') }],
    location: {
      kind,
      origin: 'inferred',
      method: kind === 'direct' ? 'host-location-access-port' : 'host-location-candidates',
      reason: kind === 'direct' ? 'single_access_port' : 'multiple_access_ports',
      flags: [],
      candidates,
    },
    first_seen_at: RECENT,
    last_seen_at: RECENT,
    stale: false,
    ...extra,
  }
}

const ACCESS: PortRoleInfo = { role: 'access', reason: null, origin: 'inferred', method: 'host-port-role', signals: [], members: [] }
const INFRA: PortRoleInfo = {
  role: 'infrastructure',
  reason: null,
  origin: 'inferred',
  method: 'host-port-role',
  signals: [
    { signal: 'neighbour_managed', interface_id: 123, member: null, table: 'neighbor_entries', record_id: 3, detail: { protocol: 'lldp', device_id: 1, device: 'lab-dev-01' } },
  ],
  members: [],
}

function sighting(device: number, name: string, port: string, extra: Partial<HostSighting> = {}): HostSighting {
  return {
    entry_id: 50 + device,
    device_id: device,
    device: name,
    bridge_port: 2,
    bridge_interface: port,
    port_interface_id: 100 + device,
    port,
    vlan_id: 10,
    stack_failure: null,
    first_seen_at: RECENT,
    last_seen_at: RECENT,
    origin: 'observed',
    confirmed: true,
    confirmed_run_id: RUN,
    attempt_status: 'complete',
    attempt_detail: null,
    role: ACCESS,
    ...extra,
  }
}

function detail(item: HostItem, extra: Partial<HostDetail> = {}, location: Partial<HostDetail['location']> = {}): HostDetail {
  return {
    ...item,
    location: {
      ...item.location,
      unconfirmed_candidates: [],
      unconfirmed_devices: [],
      age_seconds: 120,
      evidence: {
        method: item.location.method ?? undefined,
        method_version: 1,
        inputs: [{ table: 'fdb_entries', id: 52, snapshot: { device: 'lab-sw-01', port: 'ge-0/0/1' } }],
        truncated: false,
        omitted: {},
        omitted_by_reason: { evidence_limit: 0 },
      },
      ...location,
    },
    sightings: [],
    unconfirmed_sightings: [],
    ip_mac: item.addresses,
    history: [],
    ...extra,
  }
}

const DIRECT = host(MAC_A, 'direct', [candidate(SW1, 'lab-sw-01', 'ge-0/0/1')])
const PROBABLE = host(MAC_B, 'probable', [candidate(SW1, 'lab-sw-01', 'ge-0/0/1'), candidate(SW2, 'lab-sw-02', 'ge-0/0/4')], {
  addresses: [],
})

function page(items: HostItem[]) {
  return { total: items.length, limit: 50, offset: 0, items }
}

// The searches of the end-hosts page. The summary bar's host count
// (refresh-ui-style D7) uses the same POST with exactly `{"limit": 1}` and no
// query; it is left out here, and shell.test.tsx checks it.
function searches(): Record<string, unknown>[] {
  return calls
    .filter((c) => c.url === '/api/hosts/search')
    .map((c) => JSON.parse(c.body ?? '{}'))
    .filter((body) => JSON.stringify(body) !== '{"limit":1}')
}

async function search(text: string, label: string, button: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value: text } })
  fireEvent.click(screen.getByRole('button', { name: button }))
  await settle()
}

// --- End-hosts page ---------------------------------------------------------

describe('end-hosts page', () => {
  it('turns off autocomplete, spelling and capitalisation in the search field', async () => {
    stubApi({ 'POST /api/hosts/search': { body: page([]) } })
    await renderAt('/hosts', 'en')
    const input = screen.getByLabelText(en.hosts.search_label)
    expect(input.getAttribute('autocomplete')).toBe('off')
    expect(input.getAttribute('spellcheck')).toBe('false')
    expect(input.getAttribute('autocapitalize')).toBe('off')
    expect(input.getAttribute('autocorrect')).toBe('off')
  })

  it('keeps the query and the detail out of storage, history state and the URL, after leaving and coming back', async () => {
    stubApi({ 'POST /api/hosts/search': { body: page([DIRECT]) }, 'POST /api/hosts/detail': { body: detail(DIRECT) } })
    localStorage.setItem('netscanner.language', 'en')
    window.history.replaceState(null, '', '/hosts')
    render(
      <I18nextProvider i18n={createI18n()}>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </I18nextProvider>,
    )
    await settle()
    const traces = () =>
      [
        window.location.href,
        JSON.stringify(window.history.state),
        JSON.stringify({ ...localStorage }),
        JSON.stringify({ ...sessionStorage }),
      ].join('\n')
    const secrets = [IP_A, MAC_A, '53:a1', 'ge-0/0/1']
    await search(IP_A, en.hosts.search_label, en.hosts.search)
    fireEvent.click(screen.getByRole('button', { name: MAC_A }))
    await settle()
    expect(screen.getByTestId('host-detail')).toBeTruthy()
    for (const secret of secrets) expect(traces()).not.toContain(secret)
    fireEvent.click(screen.getByRole('link', { name: en.nav.devices }))
    await settle()
    expect(window.location.pathname).toBe('/devices')
    await act(async () => {
      window.history.back()
      await new Promise((resolve) => setTimeout(resolve, 20))
    })
    await settle()
    expect(window.location.pathname).toBe('/hosts')
    expect(screen.queryByTestId('host-detail')).toBeNull()
    for (const secret of secrets) expect(traces()).not.toContain(secret)
    expect(Object.keys(localStorage)).toEqual(['netscanner.language'])
    expect(sessionStorage.length).toBe(0)
  })

  it('accepts only the query forms of the backend', () => {
    for (const ok of [IP_A, '2001:db8::53a1', MAC_A, '00-00-5E-00-53-A1', '0000.5e00.53a1', '00005e0053a1', ` ${IP_A} `]) {
      expect(isHostQuery(ok)).toBe(true)
    }
    for (const bad of ['', 'lab-sw-01', '192.0.2', '192.0.2.256', '00:00:5e:00:53', '2001:db8::1%eth0', 'x'.repeat(65), '192.0.2.0/24']) {
      expect(isHostQuery(bad)).toBe(false)
    }
  })

  it('lists each address once when several sources report it; the detail keeps every source', async () => {
    const fromSwitch = { address: IP_A, current: true, stale: true, origin: 'observed' as const, source: source('ip_mac_entries', SW1, 'lab-sw-01') }
    const fromRouter = { address: IP_A, current: true, stale: false, origin: 'observed' as const, source: source('ip_mac_entries', 1, 'lab-dev-01') }
    const old = { address: '192.0.2.62', current: false, stale: true, origin: 'observed' as const, source: source('ip_mac_entries', 1, 'lab-dev-01') }
    expect(uniqueAddresses([fromSwitch, old, fromRouter])).toEqual([fromRouter, old])
    const item = { ...DIRECT, addresses: [fromSwitch, old, fromRouter] }
    stubApi({ 'POST /api/hosts/search': { body: page([item]) }, 'POST /api/hosts/detail': { body: detail(item) } })
    await renderAt('/hosts', 'es')
    await search(IP_A, es.hosts.search_label, es.hosts.search)
    const listed = within(screen.getByTestId(`host-${MAC_A}`)).getAllByTestId('address')
    expect(listed.map((a) => a.querySelector('code')?.textContent)).toEqual([IP_A, '192.0.2.62'])
    // The kept entry is the current one that is not stale.
    expect(listed[0].textContent).not.toContain(es.provenance.stale_short)
    fireEvent.click(screen.getByRole('button', { name: MAC_A }))
    await settle()
    const rows = within(screen.getByTestId('host-detail'))
      .getAllByRole('row')
      .filter((row) => row.querySelector('code')?.textContent === IP_A)
    expect(rows).toHaveLength(2)
  })

  for (const [language, texts] of LANGUAGES) {
    it(`shows a direct location with its marks (${language})`, async () => {
      stubApi({ 'POST /api/hosts/search': (body) => ({ body: page(body?.query === IP_A ? [DIRECT] : [DIRECT, PROBABLE]) }) })
      await renderAt('/hosts', language)
      expect(screen.getByRole('link', { name: texts.nav.hosts }).getAttribute('href')).toBe('/hosts')
      await search(IP_A, texts.hosts.search_label, texts.hosts.search)
      expect(searches().at(-1)).toEqual({ limit: 50, offset: 0, query: IP_A })
      const row = screen.getByTestId(`host-${MAC_A}`)
      const location = within(row).getByTestId('location')
      expect(location.textContent).toContain('lab-sw-01')
      expect(location.textContent).toContain('ge-0/0/1')
      expect(within(location).getByTestId('kind').textContent).toBe(texts.hosts.kind.direct)
      expect(within(location).getByText(texts.provenance.inferred)).toBeTruthy()
      const address = within(row).getByTestId('address')
      expect(address.textContent).toContain(IP_A)
      expect(within(address).getByText(texts.provenance.observed)).toBeTruthy()
      expect(screen.queryByTestId(`host-${MAC_B}`)).toBeNull()
    })

    it(`lists two candidates of a probable location with the reason in words (${language})`, async () => {
      stubApi({
        'POST /api/hosts/search': { body: page([PROBABLE]) },
        'POST /api/hosts/detail': { body: detail(PROBABLE, { sightings: [sighting(SW1, 'lab-sw-01', 'ge-0/0/1'), sighting(SW2, 'lab-sw-02', 'ge-0/0/4')] }) },
      })
      await renderAt('/hosts', language)
      fireEvent.click(screen.getByRole('button', { name: MAC_B }))
      await settle()
      const panel = screen.getByTestId('host-detail')
      expect(calls.find((c) => c.url === '/api/hosts/detail')?.body).toBe(JSON.stringify({ mac: MAC_B }))
      const candidates = within(panel).getAllByTestId('candidates')[0]
      const items = within(candidates).getAllByRole('listitem')
      expect(items).toHaveLength(2)
      expect(items[0].textContent).toContain('lab-sw-01 · ge-0/0/1')
      expect(items[1].textContent).toContain('lab-sw-02 · ge-0/0/4')
      for (const item of items) expect(within(item).getByTestId('kind').textContent).toBe(texts.hosts.kind.probable)
      expect(within(panel).getByTestId('reason').textContent).toBe(texts.hosts.reason.multiple_access_ports)
      expect(within(panel).getByTestId('method').textContent).toContain(texts.hosts.method['host-location-candidates'])
      expect(within(panel).getAllByTestId('sighting')).toHaveLength(2)
    })

    it(`shows an unconfirmed sighting apart with its reason (${language})`, async () => {
      const item = host(MAC_C, 'direct', [candidate(SW1, 'lab-sw-01', 'ge-0/0/1')])
      item.location.reason = 'unconfirmed_alternative'
      item.location.kind = 'probable'
      item.location.flags = ['unconfirmed_devices']
      stubApi({
        'POST /api/hosts/search': { body: page([item]) },
        'POST /api/hosts/detail': {
          body: detail(
            item,
            {
              sightings: [sighting(SW1, 'lab-sw-01', 'ge-0/0/1')],
              unconfirmed_sightings: [
                sighting(SW2, 'lab-sw-02', 'ge-0/0/4', { confirmed: false, confirmed_run_id: null, attempt_status: 'no_response' }),
              ],
            },
            {
              unconfirmed_devices: [SW2],
              unconfirmed_candidates: [candidate(SW2, 'lab-sw-02', 'ge-0/0/4', { unconfirmed: true, reason: 'no_response' })],
            },
          ),
        },
      })
      await renderAt('/hosts', language)
      fireEvent.click(screen.getByRole('button', { name: MAC_C }))
      await settle()
      const panel = screen.getByTestId('host-detail')
      const candidates = within(panel).getByTestId('candidates')
      expect(within(candidates).getAllByRole('listitem')).toHaveLength(1)
      expect(candidates.textContent).not.toContain('lab-sw-02')
      const apart = within(panel).getByTestId('unconfirmed')
      const row = within(apart).getByTestId('unconfirmed-sighting')
      expect(row.textContent).toContain('lab-sw-02')
      expect(within(row).getByTestId('unconfirmed-reason').textContent).toBe(texts.hosts.attempt.no_response)
      expect(within(panel).getByTestId('reason').textContent).toBe(texts.hosts.reason.unconfirmed_alternative)
      const flags = within(panel).getByTestId('flags')
      expect(flags.textContent).toContain(texts.hosts.flag.unconfirmed_devices)
      expect(within(flags).getByRole('link').getAttribute('href')).toBe(`/devices/${SW2}`)
      expect(within(panel).getByTestId('unconfirmed-candidates').textContent).toContain(texts.hosts.attempt.no_response)
    })

    it(`keeps a MAC address search out of the address bar (${language})`, async () => {
      stubApi({ 'POST /api/hosts/search': { body: page([DIRECT]) }, 'POST /api/hosts/detail': { body: detail(DIRECT) } })
      await renderAt('/hosts', language)
      await search(MAC_A, texts.hosts.search_label, texts.hosts.search)
      fireEvent.click(screen.getByRole('button', { name: MAC_A }))
      await settle()
      expect(screen.getByTestId('host-detail')).toBeTruthy()
      expect(screen.getByTestId('url').textContent).toBe('/hosts')
      expect(searches().at(-1)?.query).toBe(MAC_A)
      for (const call of calls) expect(call.url).not.toContain('53:a1')
    })

    it(`refuses an invalid search with the accepted formats, without sending it (${language})`, async () => {
      stubApi({ 'POST /api/hosts/search': { body: page([DIRECT]) } })
      await renderAt('/hosts', language)
      expect(searches()).toHaveLength(1) // the initial list
      await search('lab-sw-01 ge-0/0/1', texts.hosts.search_label, texts.hosts.search)
      expect(screen.getByTestId('invalid-query').textContent).toBe(texts.hosts.invalid_query)
      expect(texts.hosts.invalid_query).toContain('00:00:5e:00:53:01')
      expect(texts.hosts.invalid_query).toContain('192.0.2.10')
      expect(searches()).toHaveLength(1)
      for (const call of calls) expect(call.body ?? '').not.toContain('ge-0/0/1')
      expect(screen.getByTestId('url').textContent).toBe('/hosts')
    })

    it(`shows the same message when the backend refuses the query (${language})`, async () => {
      stubApi({
        'POST /api/hosts/search': (body) =>
          body?.query ? { status: 422, body: { detail: [{ field: 'query', reason: 'invalid_query' }] } } : { body: page([]) },
      })
      await renderAt('/hosts', language)
      await search('2001:db8::53a1', texts.hosts.search_label, texts.hosts.search)
      expect(screen.getByTestId('invalid-query').textContent).toBe(texts.hosts.invalid_query)
    })

    it(`shows a host known only from ARP as not located, with its reason, in the table and the detail (${language})`, async () => {
      const arp = host(MAC_C, 'not_located', [], { vlans: [] })
      arp.location = { kind: 'not_located', origin: 'inferred', method: null, reason: 'no_current_sighting', flags: [], candidates: [] }
      stubApi({
        'POST /api/hosts/search': { body: page([arp]) },
        'POST /api/hosts/detail': { body: detail(arp, {}, { age_seconds: null, evidence: null }) },
      })
      await renderAt('/hosts', language)
      const location = within(screen.getByTestId(`host-${MAC_C}`)).getByTestId('location')
      expect(within(location).getByTestId('kind').textContent).toBe(texts.hosts.kind.not_located)
      expect(location.textContent).toContain(texts.hosts.reason.no_current_sighting)
      expect(location.textContent).not.toContain(texts.hosts.kind.probable)
      fireEvent.click(screen.getByRole('button', { name: MAC_C }))
      await settle()
      const panel = screen.getByTestId('host-detail')
      expect(within(panel).getByTestId('kind').textContent).toBe(texts.hosts.kind.not_located)
      expect(within(panel).getByTestId('reason').textContent).toBe(texts.hosts.reason.no_current_sighting)
      expect(within(panel).queryByTestId('candidates')).toBeNull()
      expect(panel.textContent).toContain(texts.hosts.no_sightings)
    })

    it(`marks a stale location and its age (${language})`, async () => {
      const stale = host(MAC_A, 'direct', [candidate(SW1, 'lab-sw-01', 'ge-0/0/1', { last_seen_at: OLD })], {
        stale: true,
        last_seen_at: OLD,
      })
      stale.location.flags = ['stale']
      stubApi({ 'POST /api/hosts/search': { body: page([stale]) } })
      await renderAt('/hosts', language)
      const location = within(screen.getByTestId(`host-${MAC_A}`)).getByTestId('location')
      const age = within(location).getByTestId('age').textContent ?? ''
      expect(age).toMatch(language === 'es' ? /3 días/ : /3 days ago/)
      expect(within(location).getByTestId('stale').textContent).toContain(texts.provenance.stale.split(',')[0])
    })

    it(`says in words a port not checked against the interface stack, with flags and history (${language})`, async () => {
      const item = host(MAC_A, 'direct', [candidate(SW2, 'lab-sw-02', 'ge-0/0/4')])
      item.location.flags = ['mixed_runs', 'stack_unverified']
      stubApi({
        'POST /api/hosts/search': { body: page([item]) },
        'POST /api/hosts/detail': {
          body: detail(item, {
            sightings: [
              sighting(SW2, 'lab-sw-02', 'ge-0/0/4', { stack_failure: 'stack_table_unavailable', vlan_id: null }),
              sighting(SW1, 'lab-sw-01', 'ge-0/0/23', { role: INFRA, confirmed_run_id: RUN - 1 }),
            ],
            history: [
              {
                table: 'fdb_entries', record_id: 9, device_id: SW1, device_name: 'lab-sw-01', first_seen_at: OLD, last_seen_at: OLD,
                present: false, stale: true, bridge_port: 1, port_name: 'ge-0/0/3', vlan_id: 20, ip_address: null,
              },
            ],
          }),
        },
      })
      await renderAt('/hosts', language)
      fireEvent.click(screen.getByRole('button', { name: MAC_A }))
      await settle()
      const panel = screen.getByTestId('host-detail')
      const flags = within(panel).getByTestId('flags').textContent
      expect(flags).toContain(texts.hosts.flag.mixed_runs)
      expect(flags).toContain(texts.hosts.flag.stack_unverified)
      expect(within(panel).getByTestId('stack-failure').textContent).toContain(texts.hosts.stack_failure.stack_table_unavailable)
      const [, infra] = within(panel).getAllByTestId('sighting')
      expect(within(infra).getByTestId('role').textContent).toBe(texts.hosts.role.infrastructure)
      const signals = within(infra).getByTestId('signals') as HTMLDetailsElement
      expect(signals.open).toBe(false) // on demand
      expect(signals.textContent).toContain('lab-dev-01')
      expect(within(panel).getByTestId('evidence').textContent).toContain('host-location-access-port v1')
      const history = within(panel).getByTestId('history')
      expect(history.textContent).toContain('ge-0/0/3')
      expect(history.textContent).toContain(texts.hosts.absent)
    })
  }
})

// --- Hosts per port in the device detail ------------------------------------

function table(outcome: string): NeighborTable {
  return { outcome, indicator: null, at: RECENT, run_id: RUN, query_id: 40 }
}

const ALL_TABLES = {
  'BRIDGE-MIB::dot1dBasePortTable': table('ok'),
  'IF-MIB::ifStackTable': table('ok'),
  'Q-BRIDGE-MIB::dot1qTpFdbTable': table('ok'),
  'BRIDGE-MIB::dot1dTpFdbTable': null,
  'Q-BRIDGE-MIB::dot1qVlanCurrentTable': table('ok'),
}

function port(name: string, role: string, hosts: DeviceHostPort['hosts'], extra: Partial<DeviceHostPort> = {}): DeviceHostPort {
  return {
    interface_id: 200,
    name,
    bridge_ports: [2],
    role,
    role_reason: null,
    origin: 'inferred',
    method: 'host-port-role',
    evidence: { method: 'host-port-role', method_version: 1, inputs: [{ table: 'interfaces', id: 200, snapshot: { port: name } }] },
    entry_count: hosts.length,
    host_count: hosts.length,
    hosts,
    ...extra,
  }
}

function device(id: number, name: string) {
  return {
    id,
    groups: {
      system: {
        first_seen_at: RECENT, last_seen_at: RECENT, stale: false, presence: 'present', source: 'SNMPv2-MIB::system',
        fields: { sys_name: { value: name, state: 'value', origin: 'observed', method: null, source: 'SNMPv2-MIB::system', query_id: 1, run_id: RUN, seen_at: RECENT, age_seconds: 1, stale: false } },
      },
      chassis: null,
      vendor: null,
      model: null,
    },
    addresses: [],
    interfaces: [],
  }
}

function stubDevice(id: number, name: string, view: DeviceHosts | Reply) {
  const reply = 'ports' in view ? { body: view } : view
  stubApi({ [`GET /api/devices/${id}`]: { body: device(id, name) }, [`GET /api/devices/${id}/hosts`]: reply })
}

const LAB_SW_01: DeviceHosts = {
  device_id: SW1,
  attempt: { run_id: RUN, status: 'complete', query_id: 40, detail: null },
  tables: ALL_TABLES,
  ports: [
    port('ge-0/0/1', 'access', [
      { mac: MAC_A, kind: 'direct', addresses: [IP_A], vlans: [10], confirmed: true, last_seen_at: RECENT },
      { mac: MAC_B, kind: 'direct', addresses: [], vlans: [20], confirmed: true, last_seen_at: RECENT },
    ]),
    port('ge-0/0/10', 'access', [], { interface_id: 210, bridge_ports: [11] }),
    port('ge-0/0/2', 'access', [], { interface_id: 202, bridge_ports: [3] }),
    port('ge-0/0/23', 'infrastructure', [], {
      interface_id: 223,
      bridge_ports: [24],
      entry_count: 2,
      evidence: {
        method: 'host-port-role',
        method_version: 1,
        inputs: [
          { table: 'interfaces', id: 223, snapshot: { port: 'ge-0/0/23', signals: ['neighbour_managed'] } },
          { table: 'neighbor_entries', id: 3, snapshot: { signal: 'neighbour_managed', member: null, protocol: 'lldp', device_id: 1, device: 'lab-dev-01' } },
        ],
      },
    }),
  ],
}

describe('hosts per port in the device detail', () => {
  for (const [language, texts] of LANGUAGES) {
    it(`shows an access port with its hosts and an infrastructure port with its signals (${language})`, async () => {
      stubDevice(SW1, 'lab-sw-01', LAB_SW_01)
      await renderAt(`/devices/${SW1}`, language)
      const section = screen.getByTestId('device-hosts')
      expect(within(section).getAllByTestId(/^port-ge-/).map((r) => r.dataset.testid)).toEqual([
        'port-ge-0/0/1',
        'port-ge-0/0/2',
        'port-ge-0/0/10',
        'port-ge-0/0/23',
      ])
      const access = within(section).getByTestId('port-ge-0/0/1')
      expect(within(access).getByTestId('role').textContent).toBe(texts.hosts.role.access)
      expect(within(access).getByText(texts.provenance.inferred)).toBeTruthy()
      expect(within(access).getByTestId('host-count').textContent).toBe('2')
      const hosts = within(access).getAllByTestId('port-host')
      expect(hosts.map((h) => h.textContent)).toEqual([
        expect.stringContaining(MAC_A),
        expect.stringContaining(MAC_B),
      ])
      expect(within(hosts[0]).getByTestId('kind').textContent).toBe(texts.hosts.kind.direct)
      const infra = within(section).getByTestId('port-ge-0/0/23')
      expect(within(infra).getByTestId('role').textContent).toBe(texts.hosts.role.infrastructure)
      expect(within(infra).getByTestId('host-count').textContent).toBe('0')
      expect(within(infra).getByTestId('entry-count').textContent).toBe('2')
      const signals = within(infra).getByTestId('port-signals') as HTMLDetailsElement
      expect(signals.open).toBe(false)
      expect(signals.textContent).toContain(
        texts.hosts.signal.neighbour_managed.replace('{{protocol}}', 'LLDP').replace('{{device}}', 'lab-dev-01'),
      )
      expect(within(section).getByTestId('attempt').textContent).toContain(texts.hosts.attempt.complete)
      expect(within(section).queryByTestId('stack-unverified')).toBeNull()
      expect(within(section).queryByTestId('no-q-bridge')).toBeNull()
    })

    it(`says when a switch without Q-BRIDGE-MIB and ifStackTable cannot be checked (${language})`, async () => {
      stubDevice(SW2, 'lab-sw-02', {
        device_id: SW2,
        attempt: { run_id: RUN, status: 'complete', query_id: 41, detail: null },
        tables: {
          ...ALL_TABLES,
          'IF-MIB::ifStackTable': table('not_available'),
          'Q-BRIDGE-MIB::dot1qTpFdbTable': table('not_available'),
          'BRIDGE-MIB::dot1dTpFdbTable': table('ok'),
          'Q-BRIDGE-MIB::dot1qVlanCurrentTable': table('not_available'),
        },
        ports: [port('ge-0/0/4', 'access', [{ mac: MAC_C, kind: 'direct', addresses: [], vlans: [], confirmed: true, last_seen_at: RECENT }])],
      })
      await renderAt(`/devices/${SW2}`, language)
      const section = screen.getByTestId('device-hosts')
      expect(within(section).getByTestId('stack-unverified').textContent).toBe(texts.device_hosts.stack_unverified)
      expect(within(section).getByTestId('no-q-bridge').textContent).toBe(texts.device_hosts.no_q_bridge)
      expect(within(section).getByTestId('port-ge-0/0/4').textContent).toContain(MAC_C)
      const tables = within(section).getByTestId('forwarding-tables')
      expect(tables.textContent).toContain(`IF-MIB::ifStackTable: ${texts.neighbors.outcome.not_available}`)
    })

    it(`says the forwarding tables are not available on the device (${language})`, async () => {
      stubDevice(SW3, 'lab-sw-03', {
        device_id: SW3,
        attempt: { run_id: RUN, status: 'not_available', query_id: null, detail: null },
        tables: { ...ALL_TABLES, 'BRIDGE-MIB::dot1dBasePortTable': table('not_available') },
        ports: [],
      })
      await renderAt(`/devices/${SW3}`, language)
      const section = screen.getByTestId('device-hosts')
      expect(within(section).getByTestId('device-hosts-empty').textContent).toBe(texts.device_hosts.empty.not_available)
    })

    it(`tells a switch without hosts apart from partial, failed, skipped and unanswered queries (${language})`, async () => {
      const cases: [string, string | null, string][] = [
        ['complete', null, texts.device_hosts.empty.no_entries],
        ['no_response', null, texts.device_hosts.empty.no_response],
        [
          'partial',
          'row_limit',
          fill(texts.device_hosts.empty.partial, { cause: `${texts.device_hosts.category.row_limit} (row_limit)` }),
        ],
        [
          'error',
          'error_status:genErr',
          fill(texts.device_hosts.empty.error, { cause: `${texts.device_hosts.category.error_status} (error_status:genErr)` }),
        ],
        [
          'skipped',
          'max_devices',
          fill(texts.device_hosts.empty.skipped, { cause: `${texts.device_hosts.limit.max_devices} (max_devices)` }),
        ],
      ]
      const seen = new Set<string>()
      for (const [status, detail, expected] of cases) {
        const tables = status === 'partial' ? { ...ALL_TABLES, 'Q-BRIDGE-MIB::dot1qTpFdbTable': table('partial') } : ALL_TABLES
        stubDevice(SW3, 'lab-sw-03', { device_id: SW3, attempt: { run_id: RUN, status, query_id: 42, detail }, tables, ports: [] })
        await renderAt(`/devices/${SW3}`, language)
        const empty = screen.getByTestId('device-hosts-empty')
        expect(empty.textContent).toBe(expected)
        expect(empty.classList.contains('warning')).toBe(status !== 'complete')
        if (status === 'partial') {
          expect(screen.getByTestId('forwarding-tables').textContent).toContain(
            `Q-BRIDGE-MIB::dot1qTpFdbTable: ${texts.neighbors.outcome.partial}`,
          )
        }
        seen.add(expected)
        cleanup()
      }
      expect(seen.size).toBe(cases.length) // no state reads as another
    })

    it(`warns that the hosts shown are unconfirmed after a partial query (${language})`, async () => {
      stubDevice(SW1, 'lab-sw-01', { ...LAB_SW_01, attempt: { run_id: RUN + 1, status: 'partial', query_id: 43, detail: 'row_limit' } })
      await renderAt(`/devices/${SW1}`, language)
      expect(screen.getByTestId('attempt-not-complete').textContent).toBe(
        fill(texts.device_hosts.not_complete.partial, { cause: `${texts.device_hosts.category.row_limit} (row_limit)` }),
      )
    })

    it(`says hosts are seen through an infrastructure or unknown port, and on an access port as before (${language})`, async () => {
      const seen = [{ mac: MAC_C, kind: 'probable' as const, addresses: [], vlans: [10], confirmed: true, last_seen_at: RECENT }]
      stubDevice(SW1, 'lab-sw-01', {
        ...LAB_SW_01,
        ports: [
          ...LAB_SW_01.ports.filter((p) => p.name !== 'ge-0/0/23'),
          port('ge-0/0/23', 'infrastructure', seen, { interface_id: 223, bridge_ports: [24] }),
          port('ae1', 'unknown', seen, { interface_id: 230, bridge_ports: [26], role_reason: 'aggregate_members_unknown' }),
        ],
      })
      await renderAt(`/devices/${SW1}`, language)
      for (const name of ['ge-0/0/23', 'ae1']) {
        const row = screen.getByTestId(`port-${name}`)
        expect(within(row).getByTestId('hosts-through').textContent).toBe(texts.device_hosts.seen_through)
        expect(within(row).getByTestId('port-host').textContent).toContain(MAC_C)
      }
      expect(within(screen.getByTestId('port-ae1')).getByTestId('role-reason').textContent).toContain(
        texts.hosts.role_reason.aggregate_members_unknown,
      )
      const access = screen.getByTestId('port-ge-0/0/1')
      expect(within(access).queryByTestId('hosts-through')).toBeNull()
      expect(within(access).getAllByTestId('port-host')).toHaveLength(2)
    })
  }

  it('keeps the rest of the detail when the hosts cannot be loaded', async () => {
    stubDevice(SW1, 'lab-sw-01', { status: 500, body: {} })
    await renderAt(`/devices/${SW1}`, 'en')
    expect(screen.getByTestId('device-hosts-error').textContent).toBe(en.device_hosts.load_error)
    expect(screen.getByRole('heading', { name: 'lab-sw-01' })).toBeTruthy()
  })
})
