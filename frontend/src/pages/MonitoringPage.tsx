/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Monitoring page (RF-07, web-ui delta of add-interface-polling): the
// monitored interfaces with their latest in and out rates, status, sample age
// and flags, every rate marked observed or inferred, with its method and the
// reason on demand. It refreshes every 30 s without reloading the page, and
// shows the consecutive overrun cycles when there are any (design D2).
// Without a rate it says why: the reason of a gap, no pair of samples yet,
// a latest sample that is not current, or no sample at all.
import { useEffect, useState } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'

import { api, type Monitoring, type MonitoredInterface, type OctetRate } from '../api'
import { formatTime, relativeAge } from '../Provenance'
import { StatusMark } from '../StatusMark'
import { MONITORING_STATE } from '../statusStates'
import { TableScroll } from '../TableScroll'

export const REFRESH_MS = 30_000

const PREFIXES: [number, string][] = [
  [1e9, 'Gbit/s'],
  [1e6, 'Mbit/s'],
  [1e3, 'kbit/s'],
  [1, 'bit/s'],
]

// 3 significant digits and the largest prefix that keeps the number >= 1.
export function formatBitRate(bps: number, language: string): string {
  const [size, unit] = PREFIXES.find(([s]) => bps >= s) ?? PREFIXES[PREFIXES.length - 1]
  const number = new Intl.NumberFormat(language, { maximumSignificantDigits: 3 }).format(bps / size)
  return `${number} ${unit}`
}

// Flags and methods are shown with their text, never with the internal name.
export function flagText(flag: string, t: TFunction): string {
  return t(`monitoring.flags.${flag}`, { defaultValue: t('monitoring.flags.other') })
}

function interfaceName(item: MonitoredInterface): string {
  return item.if_name || item.if_descr || `ifIndex ${item.if_index}`
}

function RateCell({ rate, testId }: { rate: OctetRate | undefined; testId: string }) {
  const { t, i18n } = useTranslation()
  const language = i18n.resolvedLanguage ?? i18n.language
  if (rate === undefined || rate.bits_per_second === null) {
    return (
      <td data-testid={testId}>
        {rate?.reason ? t(`monitoring.value_reasons.${rate.reason}`, { defaultValue: '—' }) : '—'}
      </td>
    )
  }
  const flags = rate.flags ?? []
  return (
    <td data-testid={testId}>
      <span className="rate">{formatBitRate(rate.bits_per_second, language)}</span>
      <span className="provenance">
        {rate.origin && <span className={`badge badge-${rate.origin}`}>{t(`provenance.${rate.origin}`)}</span>}
        {flags.map((flag) => (
          <span key={flag} className="badge badge-flag">
            {flagText(flag, t)}
          </span>
        ))}
        <details className="provenance-details">
          <summary>{t('monitoring.details')}</summary>
          <dl>
            <dt>{t('provenance.method')}</dt>
            <dd>
              {rate.method ? (
                <>
                  {t(`monitoring.methods.${rate.method}`, { defaultValue: rate.method })} <code>{rate.method}</code>
                </>
              ) : (
                t('provenance.no_method')
              )}
            </dd>
            <dt>{t('monitoring.reason')}</dt>
            <dd>
              {rate.method
                ? t(`monitoring.method_reasons.${rate.method}`, { defaultValue: '—' })
                : '—'}
            </dd>
          </dl>
        </details>
      </span>
    </td>
  )
}

function noRate(item: MonitoredInterface, t: TFunction): string {
  if (item.status !== 'current') return t(`monitoring.no_rate.${item.status}`)
  if (item.latest_rate_gap) {
    const reason = t(`monitoring.gap_reasons.${item.latest_rate_gap.reason}`, {
      defaultValue: t('monitoring.gap_reasons.other'),
    })
    return t('monitoring.no_rate.gap', { reason })
  }
  return t('monitoring.no_rate_yet')
}

function Row({ item }: { item: MonitoredInterface }) {
  const { t, i18n } = useTranslation()
  const language = i18n.resolvedLanguage ?? i18n.language
  const point = item.status === 'current' ? item.latest_rates : null
  return (
    <tr data-testid={`monitored-${item.interface_id}`}>
      <td>
        <Link to={`/devices/${item.device_id}`}>{item.device_name || t('device.title', { id: item.device_id })}</Link>
      </td>
      <td>
        <span className="if-name">{interfaceName(item)}</span>
        {item.if_descr && item.if_descr !== item.if_name && <div className="muted">{item.if_descr}</div>}
      </td>
      <td>{item.speed_bps ? formatBitRate(item.speed_bps, language) : '—'}</td>
      <td data-testid="status">
        <StatusMark state={MONITORING_STATE[item.status] ?? 'nodata'}>{t(`monitoring.status.${item.status}`)}</StatusMark>
      </td>
      <td data-testid="latest-sample">
        {item.latest_sample_at === null ? (
          t('monitoring.never')
        ) : (
          <>
            {formatTime(item.latest_sample_at, language)}
            {item.sample_age_s !== null && <div className="muted">{relativeAge(item.sample_age_s, language)}</div>}
          </>
        )}
      </td>
      {point ? (
        <>
          <RateCell rate={point.in_octets} testId="rate-in" />
          <RateCell rate={point.out_octets} testId="rate-out" />
          <td data-testid="flags">
            {point.flags.length === 0
              ? '—'
              : point.flags.map((flag) => (
                  <span key={flag} className="badge badge-flag">
                    {flagText(flag, t)}
                  </span>
                ))}
          </td>
        </>
      ) : (
        <td colSpan={3} data-testid="no-rate" className="muted">
          {noRate(item, t)}
        </td>
      )}
    </tr>
  )
}

export function MonitoringPage() {
  const { t } = useTranslation()
  const [data, setData] = useState<Monitoring | null>(null)
  const [error, setError] = useState(false)

  useEffect(() => {
    let alive = true
    const load = () => {
      api
        .get<Monitoring>('/api/monitoring')
        .then((reply) => {
          if (!alive) return
          setData(reply)
          setError(false)
        })
        .catch(() => alive && setError(true))
    }
    load()
    const timer = window.setInterval(load, REFRESH_MS)
    return () => {
      alive = false
      window.clearInterval(timer)
    }
  }, [])

  return (
    <section>
      <h2>{t('monitoring.title')}</h2>
      <p className="muted">{t('monitoring.refresh')}</p>
      {error && <p role="alert">{t('errors.load')}</p>}
      {data === null ? (
        !error && <p>{t('common.loading')}</p>
      ) : (
        <>
          {data.consecutive_overruns > 0 && (
            <p className="notice" role="status" data-testid="overruns">
              {t('monitoring.overruns', { count: data.consecutive_overruns })}
            </p>
          )}
          <p data-testid="monitored-count">
            {t('monitoring.count', { count: data.items.length, max: data.max_interfaces })}
          </p>
          {data.items.length === 0 ? (
            <p>{t('monitoring.none')}</p>
          ) : (
            <div className="card">
              <TableScroll label={t('monitoring.title')}>
                <table className="monitoring">
                  <thead>
                    <tr>
                      <th>{t('monitoring.device')}</th>
                      <th>{t('monitoring.interface')}</th>
                      <th>{t('monitoring.speed')}</th>
                      <th>{t('monitoring.state')}</th>
                      <th>{t('monitoring.latest_sample')}</th>
                      <th>{t('monitoring.in')}</th>
                      <th>{t('monitoring.out')}</th>
                      <th>{t('monitoring.flags_title')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((item) => (
                      <Row key={item.selection_id} item={item} />
                    ))}
                  </tbody>
                </table>
              </TableScroll>
            </div>
          )}
        </>
      )}
    </section>
  )
}
