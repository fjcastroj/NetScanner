/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Summary bar (RF-11, RF-14; refresh-ui-style D7, web-ui spec). Three values
// from existing endpoints only:
// - devices: GET /api/devices?limit=1 (its total);
// - end hosts: POST /api/hosts/search with no query (its total), so nothing
//   about end hosts reaches a URL;
// - the latest discovery run: GET /api/runs?limit=1.
// Devices and the run refresh on load, on page change and every 60 s; end
// hosts only on load and page change, never periodically, because the server
// recomputes every host on each call. Nothing is requested while the page is
// hidden; when it is shown again, the three values refresh once, and so they do
// when the discovery page sees the run it follows finish (runEvents.ts). Each
// value fails on its own and shows "no data", never zero. The region has no aria-live, so a
// refresh is not announced.
import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useLocation } from 'react-router'

import { api, type Page, type Run } from './api'
import { formatTime } from './Provenance'
import { RUN_FINISHED_EVENT } from './runEvents'
import { StatusMark } from './StatusMark'
import { RUN_STATE } from './statusStates'

export const SUMMARY_REFRESH_MS = 60_000

type Loaded<T> = { state: 'loading' } | { state: 'ready'; value: T } | { state: 'error' }

const hidden = () => document.visibilityState === 'hidden'

function NoData() {
  const { t } = useTranslation()
  return <StatusMark state="nodata">{t('state.nodata')}</StatusMark>
}

function CountValue({ count }: { count: Loaded<number> }) {
  const { t, i18n } = useTranslation()
  if (count.state === 'loading') return <>{t('common.loading')}</>
  if (count.state === 'error') return <NoData />
  return <span className="summary-number">{count.value.toLocaleString(i18n.resolvedLanguage ?? i18n.language)}</span>
}

function RunValue({ run }: { run: Loaded<Run | null> }) {
  const { t, i18n } = useTranslation()
  if (run.state === 'loading') return <>{t('common.loading')}</>
  if (run.state === 'error') return <NoData />
  if (run.value === null) return <>{t('summary.no_run')}</>
  const latest = run.value
  const at = latest.finished_at ?? latest.started_at ?? latest.requested_at
  return (
    <>
      <StatusMark state={RUN_STATE[latest.status] ?? 'nodata'}>{t(`runs.${latest.status}`)}</StatusMark>{' '}
      <time className="summary-time" dateTime={at}>
        {formatTime(at, i18n.resolvedLanguage ?? i18n.language)}
      </time>
    </>
  )
}

export function SummaryBar() {
  const { t } = useTranslation()
  const { pathname } = useLocation()
  const [devices, setDevices] = useState<Loaded<number>>({ state: 'loading' })
  const [hosts, setHosts] = useState<Loaded<number>>({ state: 'loading' })
  const [run, setRun] = useState<Loaded<Run | null>>({ state: 'loading' })
  const alive = useRef(true)

  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])

  const refreshFrequent = useCallback(() => {
    api
      .get<Page<unknown>>('/api/devices?limit=1')
      .then((page) => alive.current && setDevices({ state: 'ready', value: page.total }))
      .catch(() => alive.current && setDevices({ state: 'error' }))
    api
      .get<Page<Run>>('/api/runs?limit=1')
      .then((page) => alive.current && setRun({ state: 'ready', value: page.items[0] ?? null }))
      .catch(() => alive.current && setRun({ state: 'error' }))
  }, [])

  const refreshHosts = useCallback(() => {
    api
      .post<Page<unknown>>('/api/hosts/search', { limit: 1 })
      .then((page) => alive.current && setHosts({ state: 'ready', value: page.total }))
      .catch(() => alive.current && setHosts({ state: 'error' }))
  }, [])

  // On load and on every page change: the three values.
  useEffect(() => {
    if (hidden()) return
    refreshFrequent()
    refreshHosts()
  }, [pathname, refreshFrequent, refreshHosts])

  // Every 60 s while visible; the three values once when the page is shown
  // again, and once when a followed discovery run finishes (while hidden, the
  // refresh on showing the page covers it).
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (!hidden()) refreshFrequent()
    }, SUMMARY_REFRESH_MS)
    const refreshAll = () => {
      if (hidden()) return
      refreshFrequent()
      refreshHosts()
    }
    document.addEventListener('visibilitychange', refreshAll)
    window.addEventListener(RUN_FINISHED_EVENT, refreshAll)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refreshAll)
      window.removeEventListener(RUN_FINISHED_EVENT, refreshAll)
    }
  }, [refreshFrequent, refreshHosts])

  return (
    <section className="summary-bar" aria-label={t('summary.label')}>
      <dl>
        <div className="summary-item" data-testid="summary-devices">
          <dt>{t('summary.devices')}</dt>
          <dd>
            <CountValue count={devices} />
          </dd>
        </div>
        <div className="summary-item" data-testid="summary-hosts">
          <dt>{t('summary.hosts')}</dt>
          <dd>
            <CountValue count={hosts} />
          </dd>
        </div>
        <div className="summary-item" data-testid="summary-run">
          <dt>{t('summary.latest_run')}</dt>
          <dd>
            <RunValue run={run} />
          </dd>
        </div>
      </dl>
    </section>
  )
}
