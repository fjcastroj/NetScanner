/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Component tests of add-topology-view task 5.5 and refresh-ui-style group 3
// (web-ui delta, RF-21). The API is a fetch stub with lab values only, and
// `cytoscape` is mocked: jsdom has no canvas, so the tests check the elements,
// layout options and styles the page gives it.
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { I18nextProvider } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { Topology, TopologyLink, TopologyNode } from './api'
import { AppRoutes } from './App'
import { createI18n } from './i18n'
import en from './locales/en.json'
import es from './locales/es.json'
import { containerId, groupLabel, layoutOptions, toElements, type MapEdge, type MapNode } from './topology/elements'
import { mapStyle, THEME_TOKENS, type Theme } from './topology/style'

type Element = MapNode | MapEdge
type Handler = (e: { target: { data: (k: string) => string } }) => void

const cy = vi.hoisted(() => {
  const state = {
    // The nodes the mocked map returns from nodes(): only what showSizes reads.
    nodes: [] as unknown[],
    instances: [] as {
      elements: unknown[]
      layout: Record<string, unknown>
      style: unknown
      handlers: Record<string, unknown>
      selected: string[]
      zoom: number
      fits: number
      layoutRuns: Record<string, unknown>[]
    }[],
  }
  return state
})

vi.mock('cytoscape', () => ({
  default: vi.fn((options: { elements: unknown[]; layout: Record<string, unknown>; style: unknown }) => {
    const instance = {
      elements: options.elements,
      layout: options.layout,
      style: options.style,
      handlers: {} as Record<string, unknown>,
      selected: [] as string[],
      zoom: 1,
      fits: 0,
      layoutRuns: [] as Record<string, unknown>[],
    }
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
      layout: (layout: Record<string, unknown>) => ({ run: () => instance.layoutRuns.push(layout) }),
      style: (style: unknown) => (instance.style = style),
      edges: () => [],
      nodes: () => cy.nodes,
      batch: (fn: () => void) => fn(),
    }
  }),
}))

const DEFAULTS: Record<string, { status?: number; body: unknown }> = {
  'GET /api/health': { body: { status: 'ok' } },
  'GET /api/auth/session': { body: { username: 'lab-admin', expires_at: '2026-11-30T18:00:00+00:00' } },
  'GET /api/status': { body: { authentication: true, admin_exists: true } },
}

type Reply = { status?: number; body: unknown }

let deviceCalls: string[] = []

// `devices` answers the device list: one reply, or one per offset (pages).
function stubApi(reply: Reply, devices?: Reply | ((offset: number) => Reply)) {
  deviceCalls = []
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string) => {
      const key = `GET ${url.split('?')[0]}`
      let route: Reply | undefined = key === 'GET /api/topology' ? reply : DEFAULTS[key]
      if (key === 'GET /api/devices' && url.includes('limit=500')) {
        deviceCalls.push(url)
        const offset = Number(new URLSearchParams(url.split('?')[1]).get('offset'))
        route = typeof devices === 'function' ? devices(offset) : devices
      }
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
  cy.nodes = []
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
    // The classes that carry the claim: a confirmed link is not one-sided, and
    // the reverse; the stale link keeps its class and is marked stale.
    const classes = (id: string) => (byId.get(id)?.classes ?? '').split(' ')
    expect(classes('link:7+31')).toContain('confirmed')
    expect(classes('link:7+31')).not.toContain('one-sided')
    expect(classes('link:3')).toContain('one-sided')
    expect(classes('link:3')).not.toContain('confirmed')
    expect(classes('link:9')).toEqual(expect.arrayContaining(['one-sided', 'stale']))
    expect(classes('link:9')).not.toContain('confirmed')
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
      ...[en.topology.expand_all, en.topology.collapse_all, en.topology.zoom_in, en.topology.zoom_out, en.topology.fit, en.topology.rearrange].map((name) =>
        controls.getByRole('button', { name }),
      ),
    ]
    for (const [i, control] of order.entries()) {
      expect(control.getAttribute('tabindex')).toBeNull() // native, focusable controls
      if (i > 0) expect(order[i - 1].compareDocumentPosition(control) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    }
    // Each table scrolls in a named region of its own, in the Tab order.
    const tables = within(screen.getByTestId('topology-tables'))
    for (const region of tables.getAllByRole('region')) expect(region.getAttribute('tabindex')).toBe('0')
    expect(tables.getAllByRole('region').map((r) => r.getAttribute('aria-label')?.replace(/\d+/, 'N'))).toEqual([
      en.topology.nodes_table.replace('{{count}}', 'N'),
      en.topology.links_table.replace('{{count}}', 'N'),
    ])
    const rowButton = within(screen.getByTestId('row-link:3')).getByRole('button', { name: en.topology.select })
    rowButton.focus()
    expect(document.activeElement).toBe(rowButton)
    fireEvent.click(rowButton)
    expect(rowButton.getAttribute('aria-pressed')).toBe('true')
    // The map is fitted once when it is drawn; the button fits it again.
    const fits = last().fits
    fireEvent.click(controls.getByRole('button', { name: en.topology.fit }))
    expect(last().fits).toBe(fits + 1)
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

// --- refresh-ui-style group 3 (design D8, D9) -----------------------------------------

function vendor(value: string | null, origin: 'observed' | 'inferred' | undefined, state: 'value' | 'absent' | 'unknown' = 'value') {
  return { value, state, origin }
}

function device(id: number, name: string, vendorValue: ReturnType<typeof vendor>) {
  const empty = { value: null, state: 'unknown' as const }
  return {
    id, management_address: null, interface_count: 0, first_seen_at: T, last_seen_at: T, stale: false,
    name: { value: name, state: 'value', origin: 'observed' }, vendor: vendorValue, model: empty, software_version: empty,
  }
}

const DEVICES = [
  device(1, 'lab-dev-01', vendor('Juniper', 'inferred')),
  device(2, 'lab-sw-01', vendor('Juniper', 'observed')),
  device(3, 'lab-sw-02', vendor(null, undefined, 'unknown')),
]

function nodeById(id: string): MapNode {
  return elements().find((e) => e.data.id === id) as MapNode
}

describe('map elements of refresh-ui-style', () => {
  const t = createI18n().t

  it('marks the ends whose identity is inferred, and only those, with no line style of their own', () => {
    const els = toElements(LAB, { hideStale: false, expanded: new Set() }, t)
    const classes = (id: string) => (els.find((e) => e.data.id === id)?.classes ?? '').split(' ')
    expect(classes('link:7+31')).toEqual(expect.arrayContaining(['confirmed', 'inferred-source', 'inferred-target']))
    expect(classes('link:3')).toContain('inferred-target')
    expect(classes('link:3')).not.toContain('inferred-source')
    const expanded = toElements(LAB, { hideStale: false, expanded: new Set(['group:4:telephone']) }, t)
    const phoneLink = expanded.find((e) => e.data.id === 'link:40') as MapEdge
    expect(phoneLink.classes.split(' ')).not.toContain('inferred-target') // not in the inventory: nothing inferred
    expect(phoneLink.classes.split(' ')).not.toContain('inferred-source')
  })

  it('draws an expanded group as a container holding its members, and a collapsed one as one node', () => {
    const expanded = toElements(LAB, { hideStale: false, expanded: new Set(['group:4:telephone']) }, t)
    const container = expanded.find((e) => e.data.id === containerId('group:4:telephone')) as MapNode
    expect(container.classes).toBe('group-container')
    expect(container.data.label).toBe(groupLabel(LAB.groups[0], t))
    expect(container.data.ref).toBe('group:4:telephone') // tapping it opens the group panel
    const members = expanded.filter((e) => e.group === 'nodes' && (e as MapNode).data.parent === container.data.id)
    expect(members.map((m) => m.data.id).sort()).toEqual(PHONES.map((p) => p.id).sort())
    const collapsed = toElements(LAB, { hideStale: false, expanded: new Set() }, t)
    expect(collapsed.some((e) => e.data.id === containerId('group:4:telephone'))).toBe(false)
    expect(collapsed.filter((e) => e.group === 'nodes' && (e as MapNode).data.parent)).toHaveLength(0)
  })

  it('gives the same elements in the same order whatever the order of the API lists', () => {
    const shuffled: Topology = { ...LAB, nodes: [...LAB.nodes].reverse(), links: [...LAB.links].reverse() }
    for (const expanded of [new Set<string>(), new Set(['group:4:telephone'])]) {
      const a = toElements(LAB, { hideStale: false, expanded }, t)
      const b = toElements(shuffled, { hideStale: false, expanded }, t)
      expect(b).toEqual(a)
      const [la, lb] = [layoutOptions(a), layoutOptions(b)]
      expect({ ...lb, depthSort: null }).toEqual({ ...la, depthSort: null })
    }
  })

  it('keeps the members of a group together at their depth', () => {
    const els = toElements(LAB, { hideStale: false, expanded: new Set(['group:4:telephone']) }, t)
    const { depthSort } = layoutOptions(els)
    const nodes = els.filter((e): e is MapNode => e.group === 'nodes' && e.data.kind !== 'container')
    const wrap = (n: MapNode) => ({ data: (key: string) => (n.data as Record<string, string>)[key] })
    const order = [...nodes].sort((a, b) => depthSort(wrap(a), wrap(b))).map((n) => n.data.id)
    const positions = PHONES.map((p) => order.indexOf(p.id)).sort((x, y) => x - y)
    expect(positions[3] - positions[0]).toBe(3) // four consecutive places
  })
})

describe('map style of refresh-ui-style', () => {
  const theme = Object.fromEntries(THEME_TOKENS.map((token, i) => [token, `#${String(i).padStart(2, '0')}2030`])) as Theme
  const style = mapStyle(theme)
  const rule = (selector: string) => style.find((r) => r.selector === selector)?.style as Record<string, unknown>

  it('draws right-angle links told apart by line style, and hollow circles for inferred ends', () => {
    expect(rule('edge')['curve-style']).toBe('taxi')
    expect(rule('edge.confirmed')['line-style']).toBe('solid')
    expect(rule('edge.one-sided')['line-style']).toBe('dashed')
    expect(rule('edge.disagree')['line-style']).toBe('dotted')
    for (const [selector, end] of [
      ['edge.inferred-source', 'source'],
      ['edge.inferred-target', 'target'],
    ]) {
      expect(rule(selector)[`${end}-arrow-shape`]).toBe('circle')
      expect(rule(selector)[`${end}-arrow-fill`]).toBe('hollow')
      expect(rule(selector)['line-style']).toBeUndefined()
    }
  })

  it('draws cards with an icon per node type and the colours of the theme tokens', () => {
    expect(rule('node').shape).toBe('round-rectangle')
    expect(rule('node')['background-color']).toBe(theme.surface)
    expect(rule('node').color).toBe(theme.text)
    const icons = ['node.managed', 'node.unmanaged', 'node.ambiguous', 'node.group'].map((s) => rule(s)['background-image'])
    expect(new Set(icons).size).toBe(4)
    for (const icon of icons) expect(String(icon).startsWith('data:image/svg+xml,')).toBe(true)
    expect(rule('node.isolated')['border-style']).toBe('dashed')
    expect(rule('node.ambiguous')['border-style']).toBe('double')
    expect(rule('node.group-container')['border-style']).toBe('dashed')
    // The container's label is under its box, so no routed link runs across it.
    expect(rule('node.group-container')['text-valign']).toBe('bottom')
  })
})

describe('topology page of refresh-ui-style', () => {
  it('records the drawn label size and where the first expanded group is, for the walk-through', async () => {
    cy.nodes = [{ id: () => 'container:group:4:telephone', isChildless: () => false, renderedBoundingBox: () => ({ x1: 10.4, y1: 20.6, x2: 300, y2: 240.2 }) }]
    stubApi({ body: LAB })
    await renderTopology('es')
    const map = screen.getByTestId('topology-map')
    expect(map.dataset.labelPx).toBe('13.0')
    expect(map.dataset.groupBox).toBe('10 21 300 240')
  })

  it('records no group box while every group is collapsed', async () => {
    stubApi({ body: LAB })
    await renderTopology('es')
    expect(screen.getByTestId('topology-map').dataset.groupBox).toBeUndefined()
  })

  for (const [language, texts] of [
    ['es', es],
    ['en', en],
  ] as const) {
    it(`shows the vendor with its mark on managed cards only (${language})`, async () => {
      stubApi({ body: LAB }, { body: { total: 3, limit: 500, offset: 0, items: DEVICES } })
      await renderTopology(language)
      expect(nodeById('device:1').data.label).toBe(`lab-dev-01\nJuniper · ${texts.provenance.inferred}`)
      expect(nodeById('device:2').data.label).toBe(`lab-sw-01\nJuniper · ${texts.provenance.observed}`)
      expect(nodeById('device:3').data.label).toBe('lab-sw-02') // unknown vendor: none shown
      expect(nodeById('lldp:4:02:00:00:aa:03:00').data.label).toBe('lab-ap-01')
    })
  }

  it('reads the device list page by page until its total', async () => {
    stubApi({ body: LAB }, (offset) => ({ body: { total: 3, limit: 500, offset, items: DEVICES.slice(offset, offset + 1) } }))
    await renderTopology('en')
    await act(async () => {})
    expect(deviceCalls).toEqual([
      '/api/devices?limit=500&offset=0',
      '/api/devices?limit=500&offset=1',
      '/api/devices?limit=500&offset=2',
    ])
    expect(nodeById('device:2').data.label).toBe(`lab-sw-01\nJuniper · ${en.provenance.observed}`)
  })

  it('shows the map, the panel and the table without vendors when the device list fails', async () => {
    stubApi({ body: LAB }, { status: 500, body: { detail: 'internal error' } })
    await renderTopology('en')
    expect(screen.getByTestId('topology-map')).toBeTruthy()
    expect(screen.getByTestId('topology-panel')).toBeTruthy()
    expect(screen.getByTestId('row-device:1')).toBeTruthy()
    expect(nodeById('device:1').data.label).toBe('lab-dev-01')
  })

  it('lays the map out with breadthfirst, managed roots and fixed options, the same on two loads', async () => {
    stubApi({ body: LAB })
    await renderTopology('en')
    const first = last()
    expect(first.layout).toMatchObject({
      name: 'breadthfirst',
      roots: ['device:1', 'device:2', 'device:3', 'device:4'],
      animate: false,
      fit: false,
    })
    expect(first.layout.boundingBox).toBeTruthy()
    expect(typeof first.layout.depthSort).toBe('function')
    expect(first.fits).toBe(1) // fitted once the layout has run
    const snapshot = (i: (typeof cy.instances)[number]) => ({ elements: i.elements, layout: { ...i.layout, depthSort: null } })
    cleanup()
    stubApi({ body: { ...LAB, nodes: [...LAB.nodes].reverse() } })
    await renderTopology('en')
    expect(snapshot(last())).toEqual(snapshot(first))
  })

  it('rearranges the map from a keyboard-reachable button, with the same layout, and fits it', async () => {
    stubApi({ body: LAB })
    await renderTopology('en')
    const button = within(screen.getByRole('group', { name: en.topology.controls })).getByRole('button', { name: en.topology.rearrange })
    expect(button.getAttribute('tabindex')).toBeNull()
    button.focus()
    expect(document.activeElement).toBe(button)
    const fits = last().fits
    fireEvent.click(button)
    expect(last().layoutRuns).toHaveLength(1)
    expect(last().layoutRuns[0]).toBe(last().layout)
    expect(last().fits).toBe(fits + 1)
  })

  for (const [language, texts] of [
    ['es', es],
    ['en', en],
  ] as const) {
    it(`explains the three link classes, their line styles and the inferred-identity end mark in the legend (${language})`, async () => {
      stubApi({ body: LAB })
      await renderTopology(language)
      const links = screen.getByTestId('legend-links')
      for (const text of [texts.topology.legend_link.confirmed, texts.topology.legend_link.one_sided, texts.topology.legend_link.disagree]) {
        expect(links.textContent).toContain(text)
      }
      expect(within(links).getAllByRole('listitem')).toHaveLength(5)
      expect(screen.getByTestId('legend-group-link').textContent).toContain(texts.topology.legend_group_link)
      expect(screen.getByTestId('legend-inferred-end').textContent).toContain(texts.topology.legend_inferred_end)
      expect(screen.getByTestId('legend-nodes').textContent).toContain(texts.topology.legend_node.container)
      // The swatches are decorative: the legend is read as text.
      for (const swatch of screen.getByTestId('legend').querySelectorAll('.legend-node, .legend-line')) {
        expect(swatch.getAttribute('aria-hidden')).toBe('true')
      }
    })
  }
})
