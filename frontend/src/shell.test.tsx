/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Application shell of refresh-ui-style (web-ui spec: Application shell, RF-11
// RF-14 Summary bar; design D6, D7). The API is a fetch stub with lab values
// only; timers and page visibility are controlled by the tests.
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { I18nextProvider } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { AppRoutes } from './App'
import { createI18n } from './i18n'
import en from './locales/en.json'
import es from './locales/es.json'

type Reply = { status?: number; body: unknown }
type Call = { method: string; url: string; body: string | null }

const RUN = {
  id: 3,
  kind: 'discovery',
  status: 'completed',
  requested_at: '2026-11-08T10:00:00+00:00',
  started_at: '2026-11-08T10:00:01+00:00',
  finished_at: '2026-11-08T10:01:30+00:00',
  error_category: null,
}

const LAB: Record<string, Reply> = {
  'GET /api/health': { body: { status: 'ok' } },
  'GET /api/auth/session': { body: { username: 'lab-admin', expires_at: '2026-11-11T10:00:00+00:00' } },
  'GET /api/status': { body: { authentication: true, admin_exists: true } },
  'GET /api/devices': { body: { total: 4, limit: 1, offset: 0, items: [] } },
  'POST /api/hosts/search': { body: { total: 12, limit: 1, offset: 0, items: [] } },
  'GET /api/runs': { body: { total: 1, limit: 1, offset: 0, items: [RUN] } },
}

let calls: Call[] = []

function stubApi(overrides: Record<string, Reply | (() => Reply)> = {}) {
  calls = []
  const routes = { ...LAB, ...overrides }
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET'
      calls.push({ method, url, body: (init?.body as string | undefined) ?? null })
      const found = routes[`${method} ${url.split('?')[0]}`]
      const route = typeof found === 'function' ? found() : found
      if (route === undefined) return Promise.resolve(new Response('{}', { status: 404 }))
      return Promise.resolve(new Response(JSON.stringify(route.body), { status: route.status ?? 200 }))
    }),
  )
}

const requests = (method: string, path: string) => calls.filter((c) => c.method === method && c.url.split('?')[0] === path)
const deviceRequests = () => requests('GET', '/api/devices')
const runRequests = () => requests('GET', '/api/runs')
const hostRequests = () => requests('POST', '/api/hosts/search')
// The bar asks for the latest run with limit=1; the discovery page with limit=20.
const barRunRequests = () => runRequests().filter((c) => c.url === '/api/runs?limit=1')
const barCounts = () => [deviceRequests().length, barRunRequests().length, hostRequests().length]

let visibility: DocumentVisibilityState = 'visible'

function setVisibility(state: DocumentVisibilityState) {
  visibility = state
  document.dispatchEvent(new Event('visibilitychange'))
}

async function settle() {
  await act(async () => {})
  await act(async () => {})
}

async function renderAt(path: string, language = 'en') {
  localStorage.setItem('netscanner.language', language)
  render(
    <I18nextProvider i18n={createI18n()}>
      <MemoryRouter initialEntries={[path]}>
        <AppRoutes />
      </MemoryRouter>
    </I18nextProvider>,
  )
  await settle()
}

beforeEach(() => {
  visibility = 'visible'
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => visibility })
})

afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
  localStorage.clear()
})

// --- Side navigation (design D6) -------------------------------------------------

const PAGES = ['settings', 'discovery', 'devices', 'hosts', 'monitoring', 'topology', 'traffic'] as const

describe('side navigation', () => {
  for (const [language, texts] of [
    ['es', es],
    ['en', en],
  ] as const) {
    it(`names every link by its text only, with the icon hidden, in ${language}`, async () => {
      stubApi()
      await renderAt('/discovery', language)
      const nav = screen.getByRole('navigation', { name: texts.nav.label })
      for (const page of PAGES) {
        const link = within(nav).getByRole('link', { name: texts.nav[page] })
        expect(link.textContent).toBe(texts.nav[page])
        const icon = link.querySelector('svg')
        expect(icon?.getAttribute('aria-hidden')).toBe('true')
        expect(icon?.getAttribute('focusable')).toBe('false')
      }
      expect(within(nav).getByRole('button', { name: texts.nav.menu })).toBeTruthy()
    })
  }

  it('marks the link of the current page, and only that one', async () => {
    stubApi()
    await renderAt('/devices')
    const nav = screen.getByRole('navigation', { name: en.nav.label })
    for (const page of PAGES) {
      const link = within(nav).getByRole('link', { name: en.nav[page] })
      expect(link.getAttribute('aria-current')).toBe(page === 'devices' ? 'page' : null)
    }
  })

  it('collapses behind a menu button that says whether it is expanded and controls the list', async () => {
    stubApi()
    await renderAt('/discovery')
    const nav = screen.getByRole('navigation', { name: en.nav.label })
    const button = within(nav).getByRole('button', { name: en.nav.menu })
    const list = document.getElementById(button.getAttribute('aria-controls') ?? '')
    expect(list?.tagName).toBe('UL')
    expect(within(list as HTMLElement).getByRole('link', { name: en.nav.hosts })).toBeTruthy()
    expect(button.getAttribute('aria-expanded')).toBe('false')
    fireEvent.click(button)
    expect(button.getAttribute('aria-expanded')).toBe('true')
    expect(list?.classList).toContain('open')
    fireEvent.click(button)
    expect(button.getAttribute('aria-expanded')).toBe('false')
  })

  it('closes the menu when a link is chosen, and opens that page', async () => {
    stubApi()
    await renderAt('/discovery')
    const nav = screen.getByRole('navigation', { name: en.nav.label })
    const button = within(nav).getByRole('button', { name: en.nav.menu })
    fireEvent.click(button)
    fireEvent.click(within(nav).getByRole('link', { name: en.nav.devices }))
    await settle()
    expect(button.getAttribute('aria-expanded')).toBe('false')
    expect(within(nav).getByRole('link', { name: en.nav.devices }).getAttribute('aria-current')).toBe('page')
  })

  it('closes the menu with Escape and returns focus to the button', async () => {
    stubApi()
    await renderAt('/discovery')
    const nav = screen.getByRole('navigation', { name: en.nav.label })
    const button = within(nav).getByRole('button', { name: en.nav.menu })
    fireEvent.click(button)
    const link = within(nav).getByRole('link', { name: en.nav.traffic })
    link.focus()
    fireEvent.keyDown(link, { key: 'Escape' })
    expect(button.getAttribute('aria-expanded')).toBe('false')
    expect(document.activeElement).toBe(button)
  })
})

// --- Summary bar (design D7) -----------------------------------------------------

describe('summary bar', () => {
  it('shows the lab counts and the latest run with its status in words, as a labelled region', async () => {
    stubApi()
    await renderAt('/discovery')
    const bar = screen.getByRole('region', { name: en.summary.label })
    expect(within(bar).getByTestId('summary-devices').textContent).toContain('4')
    expect(within(bar).getByTestId('summary-hosts').textContent).toContain('12')
    const run = within(bar).getByTestId('summary-run')
    expect(run.textContent).toContain(en.runs.completed)
    expect(run.querySelector('.status-mark-ok svg')?.getAttribute('aria-hidden')).toBe('true')
    // Refreshes are not announced.
    expect(bar.getAttribute('aria-live')).toBeNull()
    expect(bar.querySelector('[aria-live]')).toBeNull()
  })

  it('is in Spanish too', async () => {
    stubApi()
    await renderAt('/discovery', 'es')
    const bar = screen.getByRole('region', { name: es.summary.label })
    expect(bar.textContent).toContain(es.summary.devices)
    expect(bar.textContent).toContain(es.summary.hosts)
    expect(bar.textContent).toContain(es.runs.completed)
  })

  it('asks for the host count with the existing POST search and no query, and nothing in a URL', async () => {
    stubApi()
    await renderAt('/discovery')
    expect(hostRequests()).toHaveLength(1)
    expect(hostRequests()[0].url).toBe('/api/hosts/search')
    expect(JSON.parse(hostRequests()[0].body ?? '{}')).toEqual({ limit: 1 })
    expect(deviceRequests()[0].url).toBe('/api/devices?limit=1')
    expect(runRequests().some((c) => c.url === '/api/runs?limit=1')).toBe(true)
  })

  it('refreshes devices and the latest run every 60 seconds, and not the host count', async () => {
    vi.useFakeTimers()
    stubApi()
    await renderAt('/settings')
    expect([deviceRequests().length, runRequests().length, hostRequests().length]).toEqual([1, 1, 1])
    await act(async () => {
      vi.advanceTimersByTime(60_000)
    })
    await settle()
    expect([deviceRequests().length, runRequests().length, hostRequests().length]).toEqual([2, 2, 1])
    await act(async () => {
      vi.advanceTimersByTime(60_000)
    })
    await settle()
    expect([deviceRequests().length, runRequests().length, hostRequests().length]).toEqual([3, 3, 1])
  })

  it('refreshes the three values on page change', async () => {
    stubApi()
    await renderAt('/settings')
    expect(hostRequests()).toHaveLength(1)
    fireEvent.click(screen.getByRole('link', { name: en.nav.monitoring }))
    await settle()
    expect([deviceRequests().length, runRequests().length, hostRequests().length]).toEqual([2, 2, 2])
  })

  it('sends nothing while the tab is hidden, and refreshes the three values once when shown', async () => {
    vi.useFakeTimers()
    stubApi()
    await renderAt('/settings')
    await act(async () => setVisibility('hidden'))
    await act(async () => {
      vi.advanceTimersByTime(5 * 60_000)
    })
    await settle()
    expect([deviceRequests().length, runRequests().length, hostRequests().length]).toEqual([1, 1, 1])
    await act(async () => setVisibility('visible'))
    await settle()
    expect([deviceRequests().length, runRequests().length, hostRequests().length]).toEqual([2, 2, 2])
    // Once only: the next tick refreshes devices and the run, not the hosts.
    await act(async () => {
      vi.advanceTimersByTime(60_000)
    })
    await settle()
    expect([deviceRequests().length, runRequests().length, hostRequests().length]).toEqual([3, 3, 2])
  })

  // A run that finishes while the discovery page follows it: the page already
  // polls the run; the bar refreshes its three values once, and nothing more.
  function labDiscovery(initial: 'running' | 'completed') {
    const state = { status: initial as string, devices: initial === 'completed' ? 4 : 0, hosts: initial === 'completed' ? 12 : 0 }
    const run = () => ({ ...RUN, status: state.status, finished_at: state.status === 'running' ? null : RUN.finished_at, progress: null, summary: null })
    stubApi({
      'GET /api/runs': () => ({ body: { total: 1, limit: 20, offset: 0, items: [run()] } }),
      'GET /api/runs/3': () => ({ body: run() }),
      'POST /api/runs': () => {
        state.status = 'pending'
        return { status: 201, body: run() }
      },
      'GET /api/devices': () => ({ body: { total: state.devices, limit: 1, offset: 0, items: [] } }),
      'POST /api/hosts/search': () => ({ body: { total: state.hosts, limit: 1, offset: 0, items: [] } }),
    })
    return state
  }

  const finish = (state: { status: string; devices: number; hosts: number }) => {
    state.status = 'completed'
    state.devices = 4
    state.hosts = 12
  }

  for (const language of ['en', 'es'] as const) {
    it(`refreshes the three values once when the followed run finishes on the discovery page (${language})`, async () => {
      vi.useFakeTimers()
      const words = language === 'es' ? es : en
      const state = labDiscovery('running')
      await renderAt('/discovery', language)
      const bar = screen.getByRole('region', { name: words.summary.label })
      expect(barCounts()).toEqual([1, 1, 1])
      expect(within(bar).getByTestId('summary-devices').textContent).toContain('0')
      expect(within(bar).getByTestId('summary-run').textContent).toContain(words.runs.running)

      // Still running at the next poll: nothing for the bar.
      await act(async () => {
        vi.advanceTimersByTime(2_000)
      })
      await settle()
      expect(barCounts()).toEqual([1, 1, 1])

      finish(state)
      await act(async () => {
        vi.advanceTimersByTime(2_000)
      })
      await settle()
      expect(barCounts()).toEqual([2, 2, 2])
      expect(within(bar).getByTestId('summary-devices').textContent).toContain('4')
      expect(within(bar).getByTestId('summary-hosts').textContent).toContain('12')
      expect(within(bar).getByTestId('summary-run').textContent).toContain(words.runs.completed)

      // Once only: the page stops polling and the bar waits for its own 60 s tick.
      await act(async () => {
        vi.advanceTimersByTime(30_000)
      })
      await settle()
      expect(barCounts()).toEqual([2, 2, 2])
    })
  }

  it('also refreshes once for a run started from the page that finishes before the next poll', async () => {
    vi.useFakeTimers()
    const state = labDiscovery('completed')
    await renderAt('/discovery')
    expect(barCounts()).toEqual([1, 1, 1])
    state.devices = 0
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: en.discovery.start }))
    })
    await settle()
    finish(state)
    state.devices = 5
    await act(async () => {
      vi.advanceTimersByTime(2_000)
    })
    await settle()
    expect(barCounts()).toEqual([2, 2, 2])
    expect(within(screen.getByRole('region', { name: en.summary.label })).getByTestId('summary-devices').textContent).toContain('5')
    await act(async () => {
      vi.advanceTimersByTime(30_000)
    })
    await settle()
    expect(barCounts()).toEqual([2, 2, 2])
  })

  it('does not refresh when the discovery page opens on a run that had already finished', async () => {
    vi.useFakeTimers()
    labDiscovery('completed')
    await renderAt('/discovery')
    await act(async () => {
      vi.advanceTimersByTime(30_000)
    })
    await settle()
    expect(barCounts()).toEqual([1, 1, 1])
  })

  it('waits for the page to be shown when the run finishes while it is hidden', async () => {
    vi.useFakeTimers()
    const state = labDiscovery('running')
    await renderAt('/discovery')
    await act(async () => setVisibility('hidden'))
    finish(state)
    await act(async () => {
      vi.advanceTimersByTime(2_000)
    })
    await settle()
    expect(barCounts()).toEqual([1, 1, 1])
    await act(async () => setVisibility('visible'))
    await settle()
    expect(barCounts()).toEqual([2, 2, 2])
  })

  it('shows "no data" for a count that fails, and still shows the others', async () => {
    stubApi({ 'POST /api/hosts/search': { status: 500, body: { detail: 'internal error' } } })
    await renderAt('/settings')
    const bar = screen.getByRole('region', { name: en.summary.label })
    const hosts = within(bar).getByTestId('summary-hosts')
    expect(hosts.textContent).toContain(en.state.nodata)
    expect(hosts.textContent).not.toContain('0')
    expect(hosts.querySelector('.status-mark-nodata svg')).toBeTruthy()
    expect(within(bar).getByTestId('summary-devices').textContent).toContain('4')
    expect(within(bar).getByTestId('summary-run').textContent).toContain(en.runs.completed)
  })

  it('says that no run has been made yet', async () => {
    stubApi({ 'GET /api/runs': { body: { total: 0, limit: 1, offset: 0, items: [] } } })
    await renderAt('/settings')
    const bar = screen.getByRole('region', { name: en.summary.label })
    expect(within(bar).getByTestId('summary-run').textContent).toContain(en.summary.no_run)
  })

  it('is not shown without a session', async () => {
    stubApi({ 'GET /api/auth/session': { status: 401, body: { detail: 'authentication required' } } })
    await renderAt('/settings')
    expect(screen.queryByRole('region', { name: en.summary.label })).toBeNull()
    expect(hostRequests()).toHaveLength(0)
  })
})
