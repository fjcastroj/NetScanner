/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Component tests of add-device-neighbors task 5.4 (web-ui delta, RF-11 RF-29).
// The API is a fetch stub with lab values only: lab-sw-01 and its five LLDP
// neighbours after the lab run, plus a conflict built for the test.
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { I18nextProvider } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { DeviceNeighbors, Group, NeighborItem, Value } from './api'
import { AppRoutes } from './App'
import { createI18n } from './i18n'
import en from './locales/en.json'
import es from './locales/es.json'

type Reply = { status?: number; body: unknown }

const DEFAULTS: Record<string, Reply> = {
  'GET /api/health': { body: { status: 'ok' } },
  'GET /api/auth/session': { body: { username: 'lab-admin', expires_at: '2026-11-30T18:00:00+00:00' } },
  'GET /api/status': { body: { authentication: true, admin_exists: true } },
  'GET /api/monitoring': { body: { items: [], consecutive_overruns: 0, max_interfaces: 100 } },
}

function stubApi(routes: Record<string, Reply>) {
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string, init?: RequestInit) => {
      const key = `${init?.method ?? 'GET'} ${url.split('?')[0]}`
      const route = routes[key] ?? DEFAULTS[key]
      if (route === undefined) return Promise.resolve(new Response('{}', { status: 404 }))
      return Promise.resolve(new Response(JSON.stringify(route.body), { status: route.status ?? 200 }))
    }),
  )
}

async function renderAt(path: string, language: string) {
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
})

// --- Lab values -------------------------------------------------------------

const SW1 = 2
const SRX = 1
const SW2 = 3
const RUN = 7

function value(v: unknown, source = 'LLDP-MIB::lldpRemTable', extra: Partial<Value> = {}): Value {
  return {
    value: v,
    state: v === null ? 'absent' : 'value',
    origin: 'observed',
    method: null,
    source,
    query_id: 40,
    run_id: RUN,
    seen_at: '2026-11-30T09:00:00+00:00',
    age_seconds: 120,
    stale: false,
    ...extra,
  }
}

function group(source: string, fields: Record<string, Value>, extra: Partial<Group> = {}): Group {
  return {
    first_seen_at: '2026-11-30T09:00:00+00:00',
    last_seen_at: '2026-11-30T09:00:00+00:00',
    stale: false,
    presence: 'present',
    source,
    fields,
    ...extra,
  }
}

type Spec = {
  id: number
  port: number
  ifName: string
  name: string
  chassis: string
  portId: string
  caps: string
  names: string[]
  addresses: string[]
}

function neighbour(s: Spec, extra: Partial<NeighborItem> = {}): NeighborItem {
  return {
    id: s.id,
    protocol: 'lldp',
    local_port_num: s.port,
    remote_index: s.id,
    groups: {
      entry: group('LLDP-MIB::lldpRemTable', {
        remote_chassis_id_subtype: value(4),
        remote_chassis_id: value(s.chassis),
        remote_port_id_subtype: value(5),
        remote_port_id: value(s.portId),
        remote_sys_name: value(s.name),
        remote_port_desc: value(s.portId),
        remote_sys_desc: value(`${s.name}, synthetic lab device`),
        remote_capabilities: value(s.caps),
      }),
      man_addr: group('LLDP-MIB::lldpRemManAddrTable', {
        man_addresses: value(s.addresses.length ? s.addresses : null, 'LLDP-MIB::lldpRemManAddrTable'),
      }),
      local_map: group('LLDP-MIB::lldpLocPortTable', {
        local_interface_id: value(500 + s.port, 'LLDP-MIB::lldpLocPortTable', { method: 'lldp-portid-ifname' }),
      }),
    },
    local_port: { state: 'mapped', interface_id: 500 + s.port, if_index: 500 + s.port, if_name: s.ifName, failure: null },
    chassis_subtype_name: 'macAddress',
    port_subtype_name: 'interfaceName',
    capabilities: { raw: s.caps, names: s.names, method: 'lldp-capabilities-bits', origin: 'observed' },
    man_addresses: s.addresses,
    match: { status: 'none', origin: 'inferred', devices: [] },
    candidacy: null,
    ...extra,
  }
}

const SRX_N = neighbour(
  { id: 3, port: 24, ifName: 'ge-0/0/23', name: 'lab-dev-01', chassis: '02:00:00:00:00:16', portId: 'reth0.3097', caps: '08', names: ['router'], addresses: ['10.99.0.13'] },
  {
    match: {
      status: 'linked',
      origin: 'inferred',
      devices: [
        {
          id: SRX,
          name: 'lab-dev-01',
          methods: [
            {
              method: 'neighbor-chassis-id',
              version: 1,
              evidence: {
                origin: 'inferred',
                inputs: [
                  { table: 'neighbor_entries', id: 3, snapshot: { remote_chassis_id: '02:00:00:00:00:16' } },
                  { table: 'devices', id: SRX, snapshot: { chassis_id: '02:00:00:00:00:16' } },
                ],
              },
            },
            {
              method: 'neighbor-management-address',
              version: 1,
              evidence: { origin: 'inferred', inputs: [{ table: 'device_addresses', id: 9, snapshot: { address: '10.99.0.13' } }] },
            },
          ],
        },
      ],
    },
  },
)

const SW2_N = neighbour(
  { id: 1, port: 25, ifName: 'ge-0/0/24', name: 'lab-sw-02', chassis: '02:00:00:aa:02:00', portId: 'port1', caps: '20', names: ['bridge'], addresses: ['10.99.0.3'] },
  {
    match: {
      status: 'linked',
      origin: 'inferred',
      devices: [{ id: SW2, name: 'lab-sw-02', methods: [{ method: 'neighbor-management-address', version: 1, evidence: { inputs: [] } }] }],
    },
  },
)

const AP_N = neighbour(
  { id: 2, port: 20, ifName: 'ge-0/0/19', name: 'lab-ap-01', chassis: '02:00:00:aa:03:00', portId: 'eth0', caps: '10', names: ['wlanAccessPoint'], addresses: ['203.0.113.10'] },
  {
    candidacy: {
      reason: null,
      addresses: [
        { address: '203.0.113.10', result: 'out_of_scope', run_id: RUN, run_status: 'completed', run_requested_at: '2026-11-30T09:00:00+00:00', reached_via: 'lldp', depth: 1, found_from: { id: SW1, name: 'lab-sw-01' }, device: null },
      ],
    },
  },
)

const PH_N = neighbour(
  { id: 4, port: 6, ifName: 'ge-0/0/5', name: 'lab-ph-01', chassis: '02:00:00:aa:04:00', portId: 'eth0', caps: '04', names: ['telephone'], addresses: ['10.99.0.9'] },
  {
    candidacy: {
      reason: null,
      addresses: [
        { address: '10.99.0.9', result: 'no_response', run_id: RUN, run_status: 'completed', run_requested_at: '2026-11-30T09:00:00+00:00', reached_via: 'lldp', depth: 1, found_from: { id: SW1, name: 'lab-sw-01' }, device: null },
      ],
    },
  },
)

const CAM_N = neighbour(
  { id: 5, port: 7, ifName: 'ge-0/0/6', name: 'lab-cam-01', chassis: '02:00:00:aa:05:00', portId: 'eth0', caps: '01', names: ['stationOnly'], addresses: [] },
  { candidacy: { reason: 'no_management_address', addresses: [] } },
)

const TABLES = {
  'LLDP-MIB::lldpRemTable': { outcome: 'ok', indicator: null, at: '2026-11-30T09:00:00+00:00', run_id: RUN, query_id: 40 },
  'LLDP-MIB::lldpRemManAddrTable': { outcome: 'ok', indicator: null, at: '2026-11-30T09:00:01+00:00', run_id: RUN, query_id: 41 },
  'CISCO-CDP-MIB::cdpCacheTable': { outcome: 'empty', indicator: 'end_of_subtree', at: '2026-11-30T09:00:02+00:00', run_id: RUN, query_id: 42 },
}

function neighbours(items: NeighborItem[], tables: DeviceNeighbors['tables'] = TABLES): DeviceNeighbors {
  return { device_id: SW1, tables, items }
}

const LAB_SW_01 = {
  id: SW1,
  groups: {
    system: group('SNMPv2-MIB::system', { sys_name: value('lab-sw-01', 'SNMPv2-MIB::system') }),
    chassis: null,
    vendor: null,
    model: null,
  },
  addresses: [],
  interfaces: [],
}

const ALL = [SW2_N, AP_N, SRX_N, PH_N, CAM_N]

function stubLabSw01(reply: Reply = { body: neighbours(ALL) }) {
  stubApi({ [`GET /api/devices/${SW1}`]: { body: LAB_SW_01 }, [`GET /api/devices/${SW1}/neighbors`]: reply })
}

function row(item: NeighborItem): HTMLElement {
  return screen.getByTestId(`neighbor-${item.id}`)
}

// --- Tests --------------------------------------------------------------------

describe('neighbours section of the device detail', () => {
  it('links a matched neighbour to its device, marked as inferred, with its methods on demand', async () => {
    stubLabSw01()
    await renderAt(`/devices/${SW1}`, 'en')
    const match = within(row(SRX_N)).getByTestId('match')
    const link = within(match).getByRole('link', { name: 'lab-dev-01' })
    expect(link.getAttribute('href')).toBe(`/devices/${SRX}`)
    expect(within(match).getByText(en.provenance.inferred)).toBeTruthy()
    expect(match.textContent).toContain(en.neighbors.inferred_notice)
    expect(match.textContent).toContain(
      `${en.neighbors.method['neighbor-chassis-id']} + ${en.neighbors.method['neighbor-management-address']}`,
    )
    const details = match.querySelector('details') as HTMLDetailsElement
    expect(details.open).toBe(false) // on demand
    fireEvent.click(within(match).getByText(en.neighbors.match_details))
    expect(details.textContent).toContain('neighbor-chassis-id v1')
    expect(details.textContent).toContain('02:00:00:00:00:16')
    expect(within(row(SRX_N)).getByTestId('local-port').textContent).toContain('ge-0/0/23')
  })

  it('shows the candidacy result of a neighbour that did not answer', async () => {
    stubLabSw01()
    await renderAt(`/devices/${SW1}`, 'es')
    const match = within(row(PH_N)).getByTestId('match')
    expect(within(match).queryByRole('link')).toBeNull()
    expect(match.textContent).toContain(es.neighbors.not_linked)
    const address = within(match).getByTestId('candidacy-address')
    expect(address.textContent).toContain('10.99.0.9')
    expect(address.textContent).toContain(es.reasons.no_response)
    expect(address.textContent).toContain(`ejecución ${RUN} (${es.runs.completed}`)
    expect(address.textContent).toContain('alcanzada por LLDP desde lab-sw-01 a profundidad 1')
  })

  for (const [language, texts] of [
    ['es', es],
    ['en', en],
  ] as const) {
    it(`shows a network-address chassis id and its match method (${language})`, async () => {
      // fix-lldp-binary-identifiers D5: the chassis id is decoded as an address.
      const phone = neighbour(
        { id: 8, port: 9, ifName: 'ge-0/0/8', name: 'lab-ph-42', chassis: '10.99.0.42', portId: 'eth0', caps: '04', names: ['telephone'], addresses: [] },
        {
          chassis_subtype_name: 'networkAddress',
          match: {
            status: 'linked',
            origin: 'inferred',
            devices: [
              {
                id: 42,
                name: 'lab-ph-42',
                methods: [
                  {
                    method: 'neighbor-chassis-address',
                    version: 1,
                    evidence: { inputs: [{ table: 'device_addresses', id: 9, snapshot: { address: '10.99.0.42' } }] },
                  },
                ],
              },
            ],
          },
        },
      )
      stubLabSw01({ body: neighbours([phone]) })
      await renderAt(`/devices/${SW1}`, language)
      const chassis = row(phone).querySelectorAll('td')[3]
      expect(chassis.textContent).toContain(`10.99.0.42 (${texts.neighbors.subtype.networkAddress})`)
      expect(chassis.textContent).not.toContain('�')
      const match = within(row(phone)).getByTestId('match')
      expect(within(match).getByRole('link', { name: 'lab-ph-42' }).getAttribute('href')).toBe('/devices/42')
      expect(match.textContent).toContain(texts.neighbors.method['neighbor-chassis-address'])
    })
  }

  it('says why a neighbour without management address was never a candidate', async () => {
    stubLabSw01()
    await renderAt(`/devices/${SW1}`, 'en')
    const match = within(row(CAM_N)).getByTestId('match')
    expect(within(match).getByTestId('never-candidate').textContent).toBe(en.neighbors.never.no_management_address)
    expect(within(row(CAM_N)).getByText(en.neighbors.no_addresses, { exact: false })).toBeTruthy()
  })

  it('shows an out-of-scope candidate with the translated reason', async () => {
    stubLabSw01()
    await renderAt(`/devices/${SW1}`, 'en')
    const address = within(row(AP_N)).getByTestId('candidacy-address')
    expect(address.textContent).toContain(en.reasons.out_of_scope)
  })

  it('shows a conflict with every candidate device and no single link', async () => {
    const conflict = neighbour(
      { id: 9, port: 8, ifName: 'ge-0/0/7', name: 'lab-sw-09', chassis: '02:00:00:aa:09:00', portId: 'eth0', caps: '20', names: ['bridge'], addresses: ['10.99.0.3'] },
      {
        match: {
          status: 'conflict',
          origin: 'inferred',
          devices: [
            { id: SRX, name: 'lab-dev-01', methods: [{ method: 'neighbor-chassis-id', version: 1, evidence: { inputs: [] } }] },
            { id: SW2, name: 'lab-sw-02', methods: [{ method: 'neighbor-management-address', version: 1, evidence: { inputs: [] } }] },
          ],
        },
      },
    )
    stubLabSw01({ body: neighbours([conflict]) })
    await renderAt(`/devices/${SW1}`, 'es')
    const match = within(row(conflict)).getByTestId('match')
    expect(match.textContent).toContain(es.neighbors.conflict)
    const links = within(match).getAllByRole('link')
    expect(links.map((l) => l.getAttribute('href'))).toEqual([`/devices/${SRX}`, `/devices/${SW2}`])
    expect(match.textContent).toContain(es.neighbors.method['neighbor-chassis-id'])
    expect(match.textContent).toContain(es.neighbors.method['neighbor-management-address'])
  })

  for (const [language, texts] of [
    ['es', es],
    ['en', en],
  ] as const) {
    it(`shows capabilities as readable names, never hexadecimal (${language})`, async () => {
      stubLabSw01()
      await renderAt(`/devices/${SW1}`, language)
      const caps = (item: NeighborItem) => within(row(item)).getByTestId('capabilities')
      const visible = (item: NeighborItem) => caps(item).firstChild?.textContent?.trim()
      expect(visible(SW2_N)).toBe(texts.neighbors.capability.bridge)
      expect(visible(AP_N)).toBe(texts.neighbors.capability.wlanAccessPoint)
      expect(visible(SRX_N)).toBe(texts.neighbors.capability.router)
      expect(visible(PH_N)).toBe(texts.neighbors.capability.telephone)
      expect(visible(CAM_N)).toBe(texts.neighbors.capability.stationOnly)
      // The raw value is only inside the provenance details, on demand.
      const details = caps(AP_N).querySelector('details') as HTMLDetailsElement
      expect(details.open).toBe(false)
      expect(details.textContent).toContain('10')
      expect(details.textContent).toContain('lldp-capabilities-bits')
    })
  }

  it('says there are no neighbours and shows each table state', async () => {
    stubApi({
      [`GET /api/devices/${SRX}`]: { body: { ...LAB_SW_01, id: SRX } },
      [`GET /api/devices/${SRX}/neighbors`]: {
        body: {
          device_id: SRX,
          items: [],
          tables: {
            'LLDP-MIB::lldpRemTable': { ...TABLES['LLDP-MIB::lldpRemTable'], outcome: 'empty' },
            'LLDP-MIB::lldpRemManAddrTable': { ...TABLES['LLDP-MIB::lldpRemManAddrTable'], outcome: 'not_available' },
            'CISCO-CDP-MIB::cdpCacheTable': null,
          },
        },
      },
    })
    await renderAt(`/devices/${SRX}`, 'en')
    const section = screen.getByTestId('neighbors')
    expect(section.textContent).toContain(en.neighbors.none)
    const states = within(section).getByTestId('table-states').textContent ?? ''
    expect(states).toContain(`LLDP-MIB::lldpRemTable: ${en.neighbors.outcome.empty}`)
    expect(states).toContain(`LLDP-MIB::lldpRemManAddrTable: ${en.neighbors.outcome.not_available}`)
    expect(states).toContain(`CISCO-CDP-MIB::cdpCacheTable: ${en.neighbors.outcome.never}`)
  })

  it('keeps the rest of the detail when the neighbours fail to load', async () => {
    stubLabSw01({ status: 500, body: {} })
    await renderAt(`/devices/${SW1}`, 'en')
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe('lab-sw-01')
    expect(screen.getByTestId('neighbors-error').textContent).toBe(en.neighbors.load_error)
    expect(screen.queryByRole('alert')).toBeNull() // only the section reports it
  })

  it('marks stale and absent neighbours', async () => {
    const stale = neighbour(
      { id: 6, port: 9, ifName: 'ge-0/0/8', name: 'lab-sw-06', chassis: '02:00:00:aa:06:00', portId: 'eth0', caps: '20', names: ['bridge'], addresses: [] },
      {
        groups: {
          ...SW2_N.groups,
          entry: group('LLDP-MIB::lldpRemTable', SW2_N.groups.entry!.fields, { stale: true, presence: 'absent' }),
        },
      },
    )
    stubLabSw01({ body: neighbours([stale]) })
    await renderAt(`/devices/${SW1}`, 'es')
    const cell = row(stale).querySelector('td') as HTMLElement
    expect(cell.textContent).toContain(es.provenance.stale_short)
    expect(cell.textContent).toContain(es.neighbors.absent)
  })

  it('changes language without reloading', async () => {
    stubLabSw01()
    await renderAt(`/devices/${SW1}`, 'es')
    expect(screen.getByRole('heading', { name: es.neighbors.title.replace('{{count}}', '5') })).toBeTruthy()
    await act(async () => {
      fireEvent.change(screen.getByRole('combobox'), { target: { value: 'en' } })
    })
    expect(screen.getByRole('heading', { name: en.neighbors.title.replace('{{count}}', '5') })).toBeTruthy()
    expect(within(row(CAM_N)).getByTestId('never-candidate').textContent).toBe(en.neighbors.never.no_management_address)
  })
})
