/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Component tests of add-topology-view task 5.5 (web-ui delta, RF-21). The API
// is a fetch stub with lab values only, and `cytoscape` is mocked: jsdom has
// no canvas, so the tests check the elements and styles the page gives it.
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { I18nextProvider } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { Topology, TopologyLink, TopologyNode } from './api'
import { AppRoutes } from './App'
import { createI18n } from './i18n'
import en from './locales/en.json'
import es from './locales/es.json'
import { toElements, type MapEdge, type MapNode } from './topology/elements'

type Element = MapNode | MapEdge
type Handler = (e: { target: { data: (k: string) => string } }) => void

const cy = vi.hoisted(() => {
  const state = {
    instances: [] as { elements: unknown[]; handlers: Record<string, unknown>; selected: string[]; zoom: number; fits: number }[],
  }
  return state
})

vi.mock('cytoscape', () => ({
  default: vi.fn((options: { elements: unknown[] }) => {
    const instance = { elements: options.elements, handlers: {} as Record<string, unknown>, selected: [] as string[], zoom: 1, fits: 0 }
    cy.instances.push(instance)
    return {
      destroy: () => undefined,
      on: (event: string, _selector: string, handler: unknown) => {
        instance.handlers[event] = handler
      },
      $: () => ({ unselect: () => (instance.selected = []) }),
      getElementById: (id: string) => ({ select: () => instance.selected.push(id) }),
      fit: () => (instance.fits += 1),
      zoom: (level?: number) => (level === undefined ? instance.zoom : (instance.zoom = level)),
    }
  }),
}))

const DEFAULTS: Record<string, { status?: number; body: unknown }> = {
  'GET /api/health': { body: { status: 'ok' } },
  'GET /api/auth/session': { body: { username: 'lab-admin', expires_at: '2026-11-30T18:00:00+00:00' } },
  'GET /api/status': { body: { authentication: true, admin_exists: true } },
}

function stubApi(reply: { status?: number; body: unknown }) {
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string) => {
      const key = `GET ${url.split('?')[0]}`
      const route = key === 'GET /api/topology' ? reply : DEFAULTS[key]
      if (route === undefined) return Promise.resolve(new Response('{}', { status: 404 }))
      return Promise.resolve(new Response(JSON.stringify(route.body), { status: route.status ?? 200 }))
    }),
  )
}

async function renderTopology(language: string) {
  localStorage.setItem('netscanner.language', language)
  render(
    <I18nextProvider i18n={createI18n()}>
      <MemoryRouter initialEntries={['/topology']}>
        <AppRoutes />
      </MemoryRouter>
    </I18nextProvider>,
  )
  await act(async () => {})
  await act(async () => {}) // the dynamic import of cytoscape
}

function last() {
  return cy.instances[cy.instances.length - 1]
}

function elements(): Element[] {
  return last().elements as Element[]
}

beforeEach(() => {
  localStorage.clear()
  cy.instances.length = 0
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

// --- Lab values (add-topology-view D9) ---------------------------------------------

const T = '2026-11-30T09:00:00+00:00'

function managed(id: number, name: string, address: string, extra: Partial<TopologyNode> = {}): TopologyNode {
  return {
    id: `device:${id}`, kind: 'managed', device_id: id, name, names: [], management_address: address, role: null,
    stale: false, last_seen_at: T, isolated: false,
    neighbor_tables: { lldp: 'ok', lldp_man_addr: 'ok', cdp: 'empty' },
    identity: null, candidates: [], entry_ids: [], self_reports: [], group: null, ...extra,
  }
}

function unmanaged(id: string, name: string, role: string, extra: Partial<TopologyNode> = {}): TopologyNode {
  return {
    id, kind: 'unmanaged', device_id: null, name, names: [name], management_address: null, role, stale: false,
    last_seen_at: T, isolated: false, neighbor_tables: {}, identity: null, candidates: [], entry_ids: [1],
    self_reports: [], group: null, ...extra,
  }
}

function link(id: string, cls: 'confirmed' | 'one_sided', a: [string, string], b: [string, string | null], extra: Partial<TopologyLink> = {}): TopologyLink {
  return {
    id, class: cls,
    ends: [
      { node: a[0], interface_id: 1, if_name: a[1], port_id: a[1], port_subtype: '5', local_port_num: 1, local_failure: null },
      { node: b[0], interface_id: null, if_name: cls === 'confirmed' ? b[1] : null, port_id: b[1], port_subtype: '5', local_port_num: null, local_failure: null },
    ],
    entries: [{ id: 7, device_id: 2, protocol: 'lldp', last_seen_at: T, stale: false, presence: 'present' }],
    identity: [{ end: 1, origin: 'inferred', status: 'linked', methods: [{ method: 'neighbor-chassis-id', version: 1 }] }],
    methods: cls === 'confirmed' ? ['topology-mutual-adjacency'] : [],
    mutual_ports_disagree: false, stale: false, origin: 'observed', ...extra,
  }
}

const PHONES = ['lab-ph-02', 'lab-ph-03', 'lab-ph-04', 'lab-ph-05'].map((name, i) =>
  unmanaged(`lldp:4:02:00:00:aa:07:0${i + 2}`, name, 'telephone', { group: 'group:4:telephone' }),
)
const CONFIRMED = link('link:7+31', 'confirmed', ['device:2', 'ge-0/0/22'], ['device:4', 'ge-0/0/0'], {
  entries: [
    { id: 7, device_id: 2, protocol: 'lldp', last_seen_at: T, stale: false, presence: 'present' },
    { id: 31, device_id: 4, protocol: 'lldp', last_seen_at: T, stale: false, presence: 'present' },
  ],
  identity: [
    { end: 1, origin: 'inferred', status: 'linked', methods: [{ method: 'neighbor-chassis-id', version: 1 }] },
    { end: 0, origin: 'inferred', status: 'linked', methods: [{ method: 'neighbor-management-address', version: 1 }] },
  ],
})
const STALE = link('link:9', 'one_sided', ['device:2', 'ge-0/0/24'], ['device:3', 'port1'], { stale: true })

const LAB: Topology = {
  generated_at: T, stale_after_seconds: 604800, counts: { nodes: 10, links: 8, groups: 1 }, max_elements: 5000,
  nodes: [
    managed(1, 'lab-dev-01', '10.99.0.13'), managed(2, 'lab-sw-01', '10.99.0.2'), managed(3, 'lab-sw-02', '10.99.0.3'),
    managed(4, 'lab-sw-03', '10.99.0.4'), unmanaged('lldp:4:02:00:00:aa:03:00', 'lab-ap-01', 'wlan_access_point'),
    ...PHONES,
  ],
  links: [
    CONFIRMED, STALE,
    link('link:3', 'one_sided', ['device:2', 'ge-0/0/23'], ['device:1', 'reth0.3097']),
    ...PHONES.map((p, i) => link(`link:${40 + i}`, 'one_sided', ['device:4', `ge-0/0/${2 + i}`], [p.id, 'eth0'], {
      identity: [{ end: 1, origin: null, status: 'not_in_inventory', methods: [] }],
    })),
  ],
  groups: [{ id: 'group:4:telephone', device_id: 4, kind: 'telephone', members: PHONES.map((p) => p.id), stale: false }],
}

const ALONE: Topology = {
  ...LAB, counts: { nodes: 1, links: 0, groups: 0 },
  nodes: [managed(1, 'lab-dev-01', '10.99.0.13', { isolated: true, neighbor_tables: { lldp: 'empty', lldp_man_addr: 'empty', cdp: 'empty' } })],
  links: [], groups: [],
}

function select(row: string) {
  fireEvent.click(within(screen.getByTestId(`row-${row}`)).getByRole('button'))
}

// --- Tests --------------------------------------------------------------------------

describe('toElements', () => {
  const t = createI18n().t

  it('collapses groups into one node and one link, and hides stale elements on demand', () => {
    const collapsed = toElements(LAB, { hideStale: false, expanded: new Set() }, t)
    const ids = collapsed.map((e) => e.data.id)
    expect(ids).toContain('group:4:telephone')
    expect(ids.some((id) => PHONES.some((p) => p.id === id))).toBe(false)
    expect(collapsed.filter((e) => e.classes === 'group-link')).toHaveLength(1)
    const expanded = toElements(LAB, { hideStale: false, expanded: new Set(['group:4:telephone']) }, t)
    expect(expanded.filter((e) => PHONES.some((p) => p.id === e.data.id))).toHaveLength(4)
    expect(expanded.map((e) => e.data.id)).not.toContain('group:4:telephone')
    const fresh = toElements(LAB, { hideStale: true, expanded: new Set() }, t)
    expect(fresh.map((e) => e.data.id)).not.toContain('link:9')
  })
})

describe('topology page', () => {
  it('draws confirmed and one-sided links with different styles and explains them in the legend', async () => {
    stubApi({ body: LAB })
    await renderTopology('en')
    const byId = new Map(elements().map((e) => [e.data.id, e]))
    expect(byId.get('link:7+31')?.classes).toBe('confirmed')
    expect(byId.get('link:3')?.classes).toBe('one-sided')
    expect(byId.get('link:9')?.classes).toBe('one-sided stale')
    const legend = screen.getByTestId('legend')
    expect(legend.textContent).toContain(en.topology.legend_link.confirmed)
    expect(legend.textContent).toContain(en.topology.legend_link.one_sided)
    expect(screen.getByRole('img', { name: /Topology map: 10 nodes, 8 links and 1 groups/ })).toBeTruthy()
  })

  for (const [language, texts] of [
    ['es', es],
    ['en', en],
  ] as const) {
    it(`shows an isolated device as "${texts.topology.isolated}" on the map, in the table and in its panel (${language})`, async () => {
      stubApi({ body: ALONE })
      await renderTopology(language)
      const [node] = elements() as MapNode[]
      expect(node.data.label).toBe(`lab-dev-01\n${texts.topology.isolated}`)
      expect(node.classes).toBe('managed isolated')
      const row = screen.getByTestId('row-device:1')
      expect(row.textContent).toContain(texts.topology.isolated)
      select('device:1')
      const panel = screen.getByTestId('topology-panel')
      expect(within(panel).getByTestId('isolated-explanation').textContent).toContain(texts.topology.isolated_explanation)
      expect(within(panel).getByRole('link', { name: texts.topology.open_device }).getAttribute('href')).toBe('/devices/1')
    })
  }

  it('opens the detail of a managed node with a link to its device page', async () => {
    stubApi({ body: LAB })
    await renderTopology('es')
    select('device:4')
    const panel = screen.getByTestId('topology-panel')
    expect(within(panel).getByRole('heading', { level: 3 }).textContent).toBe('lab-sw-03')
    expect(within(panel).getByRole('link', { name: es.topology.open_device }).getAttribute('href')).toBe('/devices/4')
    expect(panel.textContent).toContain(`${es.topology.table.cdp}: ${es.neighbors.outcome.empty}`)
    expect(last().selected).toEqual(['device:4'])
  })

  it('opens the detail of a confirmed link with its entries and inferred identities', async () => {
    stubApi({ body: LAB })
    await renderTopology('en')
    select('link:7+31')
    const panel = screen.getByTestId('topology-panel')
    expect(within(panel).getByRole('heading', { level: 3 }).textContent).toBe(en.topology.link_class.confirmed)
    expect(panel.textContent).toContain('lab-sw-01 · ge-0/0/22 — lab-sw-03 · ge-0/0/0')
    expect(panel.textContent).toContain(en.topology.method['topology-mutual-adjacency'])
    expect(within(panel).getByTestId('link-entries').querySelectorAll('li')).toHaveLength(2)
    expect(within(panel).getAllByText(en.provenance.inferred).length).toBeGreaterThan(0)
  })

  it('selects an element tapped on the map', async () => {
    stubApi({ body: LAB })
    await renderTopology('en')
    const tap = last().handlers.tap as Handler
    act(() => tap({ target: { data: () => 'device:2' } }))
    expect(within(screen.getByTestId('topology-panel')).getByRole('heading', { level: 3 }).textContent).toBe('lab-sw-01')
  })

  it('expands and collapses the phone group', async () => {
    stubApi({ body: LAB })
    await renderTopology('es')
    expect(screen.getByTestId('row-group:4:telephone').textContent).toContain(`${es.topology.kind.telephone} (4)`)
    expect(screen.queryByTestId(`row-${PHONES[0].id}`)).toBeNull()
    select('group:4:telephone')
    fireEvent.click(screen.getByRole('button', { name: es.topology.expand_group }))
    await act(async () => {})
    expect(screen.getByTestId(`row-${PHONES[0].id}`)).toBeTruthy()
    expect(elements().filter((e) => PHONES.some((p) => p.id === e.data.id))).toHaveLength(4)
    fireEvent.click(screen.getByRole('button', { name: es.topology.collapse_group }))
    await act(async () => {})
    expect(screen.queryByTestId(`row-${PHONES[0].id}`)).toBeNull()
  })

  it('hides stale elements from the map and the table', async () => {
    stubApi({ body: LAB })
    await renderTopology('en')
    expect(screen.getByTestId('row-link:9')).toBeTruthy()
    fireEvent.click(screen.getByRole('checkbox', { name: en.topology.hide_stale }))
    await act(async () => {})
    expect(screen.queryByTestId('row-link:9')).toBeNull()
    expect(elements().map((e) => e.data.id)).not.toContain('link:9')
    fireEvent.click(screen.getByRole('checkbox', { name: en.topology.hide_stale }))
    await act(async () => {})
    expect(screen.getByTestId('row-link:9').textContent).toContain(en.provenance.stale_short)
  })

  it('keeps every control and row reachable with the keyboard, in reading order', async () => {
    stubApi({ body: LAB })
    await renderTopology('en')
    const controls = within(screen.getByRole('group', { name: en.topology.controls }))
    const order = [
      controls.getByRole('checkbox', { name: en.topology.hide_stale }),
      ...[en.topology.expand_all, en.topology.collapse_all, en.topology.zoom_in, en.topology.zoom_out, en.topology.fit].map((name) =>
        controls.getByRole('button', { name }),
      ),
    ]
    for (const [i, control] of order.entries()) {
      expect(control.getAttribute('tabindex')).toBeNull() // native, focusable controls
      if (i > 0) expect(order[i - 1].compareDocumentPosition(control) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    }
    const rowButton = within(screen.getByTestId('row-link:3')).getByRole('button', { name: en.topology.select })
    rowButton.focus()
    expect(document.activeElement).toBe(rowButton)
    fireEvent.click(rowButton)
    expect(rowButton.getAttribute('aria-pressed')).toBe('true')
    fireEvent.click(controls.getByRole('button', { name: en.topology.fit }))
    expect(last().fits).toBe(1)
  })

  it('shows the count and the ceiling when the topology is too large', async () => {
    stubApi({ status: 422, body: { detail: [{ field: 'topology', reason: 'topology_limit' }], count: 6200, max_elements: 5000 } })
    await renderTopology('es')
    expect(screen.getByTestId('topology-limit').textContent).toBe(
      es.topology.limit.replace('{{count}}', '6200').replace('{{max}}', '5000'),
    )
    expect(screen.queryByTestId('topology-map')).toBeNull()
  })

  it('changes language without reloading', async () => {
    stubApi({ body: LAB })
    await renderTopology('es')
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe(es.topology.title)
    await act(async () => {
      fireEvent.change(screen.getByRole('combobox'), { target: { value: 'en' } })
    })
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe(en.topology.title)
    expect(screen.getByTestId('legend').textContent).toContain(en.topology.legend_node.isolated)
  })
})
