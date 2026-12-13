/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// End hosts (add-host-location D11, web-ui spec RF-14 RF-15 RF-29). The search
// is one exact IP or MAC address, kept in the page state and sent in a POST
// body, so it never reaches the address bar, the history or an access log.
// Text that is neither address is refused here with the accepted formats and
// never sent. A location carries two separate marks: its kind (direct or
// probable) and its origin (always inferred); addresses and forwarding
// entries are observed. The detail says the method, reason and flags in
// words, lists the confirmed sightings with their port role and signals, the
// unconfirmed ones apart with why, and the history.
import { useEffect, useState, type FormEvent } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'

import {
  api,
  ApiError,
  type HostAddress,
  type HostCandidate,
  type HostDetail,
  type HostEvidence,
  type HostItem,
  type HostLocation,
  type HostSighting,
  type LocationKind,
  type Page,
  type PortRoleInfo,
} from '../api'
import { formatTime, relativeAge } from '../Provenance'
import { TableScroll } from '../TableScroll'

const PAGE_SIZE = 50

// --- The accepted query forms (the backend's hosts/query.py) -------------------

const MAX_QUERY_LENGTH = 64
const MAC_FORMS = [
  /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i,
  /^[0-9a-f]{2}(-[0-9a-f]{2}){5}$/i,
  /^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/i,
  /^[0-9a-f]{12}$/i,
]
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

function isIpv6(text: string): boolean {
  if (!text.includes(':') || !/^[0-9a-f:.]+$/i.test(text)) return false
  try {
    new URL(`http://[${text}]/`)
    return true
  } catch {
    return false
  }
}

// True when the backend would accept ``text`` as a query; checked before
// sending, so a refused text never leaves the page.
export function isHostQuery(text: string): boolean {
  const value = text.trim()
  if (!value || value.length > MAX_QUERY_LENGTH) return false
  return MAC_FORMS.some((form) => form.test(value)) || IPV4.test(value) || isIpv6(value)
}

// --- Shared pieces ------------------------------------------------------------------

function deviceName(id: number, name: string | null, t: TFunction): string {
  return name ?? t('device.title', { id })
}

function portName(port: string | null, bridgePort: number, t: TFunction): string {
  return port ?? t('hosts.bridge_port', { n: bridgePort })
}

function language(i18n: { resolvedLanguage?: string; language: string }): string {
  return i18n.resolvedLanguage ?? i18n.language
}

export function KindMark({ kind }: { kind: LocationKind }) {
  const { t } = useTranslation()
  return (
    <span className={`badge badge-kind badge-kind-${kind}`} data-testid="kind">
      {t(`hosts.kind.${kind}`)}
    </span>
  )
}

function OriginMark({ origin }: { origin: string }) {
  const { t } = useTranslation()
  return <span className={`badge badge-${origin}`}>{t(`provenance.${origin}`, { defaultValue: origin })}</span>
}

function seconds(iso: string): number {
  return Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000)
}

function Age({ iso, stale }: { iso: string; stale: boolean }) {
  const { t, i18n } = useTranslation()
  const lang = language(i18n)
  return (
    <>
      <span className="age" title={formatTime(iso, lang)} data-testid="age">
        {relativeAge(seconds(iso), lang)}
      </span>
      {stale && (
        <span className="badge badge-stale" data-testid="stale">
          {t('provenance.stale', { time: formatTime(iso, lang) })}
        </span>
      )}
    </>
  )
}

// One entry per address for the list: the same address may come from several
// sources (switches, tables). The entry kept is the most current one: current
// and not stale, then current, then not current; the detail shows every source.
export function uniqueAddresses(addresses: HostAddress[]): HostAddress[] {
  const rank = (a: HostAddress) => (a.current ? (a.stale ? 1 : 0) : 2)
  const best = new Map<string, HostAddress>()
  for (const a of addresses) {
    const kept = best.get(a.address)
    if (!kept || rank(a) < rank(kept)) best.set(a.address, a)
  }
  return [...best.values()]
}

function Addresses({ addresses }: { addresses: HostAddress[] }) {
  const { t } = useTranslation()
  if (addresses.length === 0) return <span className="muted">{t('hosts.no_addresses')}</span>
  return (
    <ul className="plain">
      {uniqueAddresses(addresses).map((a) => (
        <li key={a.address} data-testid="address">
          <code>{a.address}</code> <OriginMark origin={a.origin} />
          {!a.current && <span className="badge badge-stale"> {t('hosts.not_current')}</span>}
          {a.current && a.stale && <span className="badge badge-stale"> {t('provenance.stale_short')}</span>}
        </li>
      ))}
    </ul>
  )
}

function CandidateText({ c }: { c: HostCandidate }) {
  const { t } = useTranslation()
  return (
    <>
      <Link to={`/devices/${c.device_id}`}>{deviceName(c.device_id, c.device_name, t)}</Link>
      {' · '}
      <strong>{portName(c.port_name, c.bridge_port, t)}</strong>
      {c.vlans.length > 0 && <span className="muted"> · {t('hosts.vlans_list', { vlans: c.vlans.join(', ') })}</span>}
    </>
  )
}

function newest(location: HostLocation, fallback: string): string {
  const times = location.candidates.map((c) => c.last_seen_at)
  return times.length ? times.reduce((a, b) => (a > b ? a : b)) : fallback
}

function LocationCell({ host }: { host: HostItem }) {
  const { t } = useTranslation()
  const loc = host.location
  return (
    <td data-testid="location">
      <KindMark kind={loc.kind} /> <OriginMark origin={loc.origin} />
      {loc.candidates.length > 0 ? (
        <ul className="plain">
          {loc.candidates.map((c) => (
            <li key={`${c.device_id}-${c.port_interface_id ?? 'bp'}-${c.bridge_port}`}>
              <CandidateText c={c} />
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">{t(`hosts.reason.${loc.reason}`, { defaultValue: loc.reason })}</p>
      )}
      {loc.kind !== 'not_located' && <Age iso={newest(loc, host.last_seen_at)} stale={host.stale} />}
    </td>
  )
}

// --- Detail -------------------------------------------------------------------------

function Signals({ role }: { role: PortRoleInfo }) {
  const { t } = useTranslation()
  if (role.signals.length === 0 && role.members.length === 0) return null
  return (
    <details className="provenance-details" data-testid="signals">
      <summary>{t('hosts.signals_title', { count: role.signals.length })}</summary>
      <ul className="fragments">
        {role.signals.map((s) => (
          <li key={`${s.signal}-${s.table}-${s.record_id}-${s.member ?? ''}`}>
            {t(`hosts.signal.${s.signal}`, {
              defaultValue: s.signal,
              device: String(s.detail.device ?? s.detail.device_id ?? '—'),
              protocol: String(s.detail.protocol ?? '').toUpperCase(),
              capabilities: Array.isArray(s.detail.capabilities) ? s.detail.capabilities.join(', ') : '',
            })}
            {s.member && <span className="muted"> {t('hosts.on_member', { member: s.member })}</span>}{' '}
            <code>
              {s.table} #{s.record_id}
            </code>
          </li>
        ))}
        {role.members.length > 0 && (
          <li>{t('hosts.members', { members: role.members.map((m) => m.name ?? m.record_id).join(', ') })}</li>
        )}
      </ul>
    </details>
  )
}

export function RoleText({ role, reason }: { role: string; reason: string | null }) {
  const { t } = useTranslation()
  return (
    <>
      <strong data-testid="role">{t(`hosts.role.${role}`, { defaultValue: role })}</strong>{' '}
      <span className="badge badge-inferred">{t('provenance.inferred')}</span>
      {reason && (
        <span className="muted" data-testid="role-reason">
          {' '}
          {t(`hosts.role_reason.${reason}`, { defaultValue: reason })}
        </span>
      )}
    </>
  )
}

function SightingRows({ sightings, unconfirmed, label }: { sightings: HostSighting[]; unconfirmed: boolean; label: string }) {
  const { t, i18n } = useTranslation()
  const lang = language(i18n)
  return (
    <TableScroll label={label}>
      <table className="sightings">
        <thead>
          <tr>
            <th>{t('hosts.col.switch')}</th>
            <th>{t('hosts.col.port')}</th>
            <th>{t('hosts.col.vlan')}</th>
            <th>{t('hosts.col.entry')}</th>
            <th>{t('hosts.col.last_seen')}</th>
            <th>{t('hosts.col.role')}</th>
            {unconfirmed && <th>{t('hosts.col.why')}</th>}
          </tr>
        </thead>
        <tbody>
          {sightings.map((s) => (
            <tr key={s.entry_id} data-testid={unconfirmed ? 'unconfirmed-sighting' : 'sighting'}>
              <td>
                <Link to={`/devices/${s.device_id}`}>{deviceName(s.device_id, s.device, t)}</Link>
              </td>
              <td>
                {portName(s.port, s.bridge_port, t)}
                {s.bridge_interface && s.bridge_interface !== s.port && (
                  <div className="muted">{t('hosts.via_bridge', { name: s.bridge_interface, n: s.bridge_port })}</div>
                )}
                {s.stack_failure && (
                  <p className="warning" data-testid="stack-failure">
                    {t('hosts.stack_failure.text', {
                      why: t(`hosts.stack_failure.${s.stack_failure}`, { defaultValue: s.stack_failure }),
                    })}
                  </p>
                )}
              </td>
              <td>{s.vlan_id ?? t('hosts.vlan_unknown')}</td>
              <td>
                <code>fdb_entries #{s.entry_id}</code> <OriginMark origin={s.origin} />
              </td>
              <td title={formatTime(s.last_seen_at, lang)}>{relativeAge(seconds(s.last_seen_at), lang)}</td>
              <td>
                <RoleText role={s.role.role} reason={s.role.reason} />
                <Signals role={s.role} />
              </td>
              {unconfirmed && (
                <td data-testid="unconfirmed-reason">
                  {t(`hosts.attempt.${s.attempt_status}`, { defaultValue: s.attempt_status })}
                  {s.attempt_detail && <code className="muted"> ({s.attempt_detail})</code>}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </TableScroll>
  )
}

export function EvidenceDetails({ evidence }: { evidence: HostEvidence | null | undefined }) {
  const { t } = useTranslation()
  if (!evidence) return null
  const omitted = Object.entries(evidence.omitted_by_reason ?? {}).filter(([, n]) => n > 0)
  return (
    <details className="provenance-details" data-testid="evidence">
      <summary>{t('provenance.evidence')}</summary>
      {evidence.method && (
        <p>
          <code>
            {evidence.method} v{evidence.method_version}
          </code>
        </p>
      )}
      <ul className="fragments">
        {(evidence.inputs ?? []).map((input, i) => (
          <li key={i}>
            <code>
              {String(input.table ?? '')} #{String(input.id ?? '')}: {JSON.stringify(input.snapshot ?? {})}
            </code>
          </li>
        ))}
      </ul>
      {omitted.length > 0 && (
        <p className="hint" data-testid="evidence-omitted">
          {omitted
            .map(([reason, n]) => t(`hosts.omitted.${reason}`, { defaultValue: reason, count: n }))
            .join(' · ')}
        </p>
      )}
    </details>
  )
}

function UnconfirmedCandidates({ candidates }: { candidates: HostCandidate[] }) {
  const { t } = useTranslation()
  if (candidates.length === 0) return null
  return (
    <div data-testid="unconfirmed-candidates">
      <p>{t('hosts.unconfirmed_candidates')}</p>
      <ul className="plain">
        {candidates.map((c) => (
          <li key={`${c.device_id}-${c.port_interface_id ?? 'bp'}-${c.bridge_port}`}>
            <CandidateText c={c} />{' '}
            <span className="muted">
              {t(`hosts.attempt.${c.reason ?? 'no_response'}`, { defaultValue: c.reason ?? '' })}
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}

function Flags({ location }: { location: HostLocation }) {
  const { t } = useTranslation()
  if (location.flags.length === 0) return null
  return (
    <ul className="plain" data-testid="flags">
      {location.flags.map((flag) => (
        <li key={flag} className="warning">
          {t(`hosts.flag.${flag}`, { defaultValue: flag })}
          {flag === 'unconfirmed_devices' && (location.unconfirmed_devices ?? []).length > 0 && (
            <>
              {' '}
              {(location.unconfirmed_devices ?? []).map((id, i) => (
                <span key={id}>
                  {i > 0 && ', '}
                  <Link to={`/devices/${id}`}>{t('device.title', { id })}</Link>
                </span>
              ))}
            </>
          )}
        </li>
      ))}
    </ul>
  )
}

function HostDetailPanel({ detail, onClose }: { detail: HostDetail; onClose: () => void }) {
  const { t, i18n } = useTranslation()
  const lang = language(i18n)
  const loc = detail.location
  return (
    <section className="card host-detail" data-testid="host-detail" aria-label={t('hosts.detail_title', { mac: detail.mac })}>
      <h3>
        {t('hosts.detail_title', { mac: detail.mac })}{' '}
        <button type="button" onClick={onClose}>
          {t('hosts.close')}
        </button>
      </h3>
      <h4>{t('hosts.location')}</h4>
      <p data-testid="detail-location">
        <KindMark kind={loc.kind} /> <OriginMark origin={loc.origin} />{' '}
        <span data-testid="reason">{t(`hosts.reason.${loc.reason}`, { defaultValue: loc.reason })}</span>
      </p>
      {loc.method && (
        <p className="muted" data-testid="method">
          {t('hosts.method_text', { method: t(`hosts.method.${loc.method}`, { defaultValue: loc.method }) })}{' '}
          <code>{loc.method}</code>
        </p>
      )}
      {loc.age_seconds !== null && loc.age_seconds !== undefined && (
        <p>
          {t('hosts.location_age', { age: relativeAge(loc.age_seconds, lang) })}
          {loc.flags.includes('stale') && (
            <span className="badge badge-stale"> {t('provenance.stale_short')}</span>
          )}
        </p>
      )}
      {loc.candidates.length > 0 && (
        <ul className="plain" data-testid="candidates">
          {loc.candidates.map((c) => (
            <li key={`${c.device_id}-${c.port_interface_id ?? 'bp'}-${c.bridge_port}`}>
              <CandidateText c={c} /> <KindMark kind={loc.kind} />
            </li>
          ))}
        </ul>
      )}
      <Flags location={loc} />
      <UnconfirmedCandidates candidates={loc.unconfirmed_candidates ?? []} />
      <EvidenceDetails evidence={loc.evidence} />

      <h4>{t('hosts.sightings', { count: detail.sightings.length })}</h4>
      {detail.sightings.length ? (
        <SightingRows sightings={detail.sightings} unconfirmed={false} label={t('hosts.sightings', { count: detail.sightings.length })} />
      ) : (
        <p className="muted">{t('hosts.no_sightings')}</p>
      )}

      {detail.unconfirmed_sightings.length > 0 && (
        <div data-testid="unconfirmed">
          <h4>{t('hosts.unconfirmed_sightings', { count: detail.unconfirmed_sightings.length })}</h4>
          <p className="hint">{t('hosts.unconfirmed_hint')}</p>
          <SightingRows
            sightings={detail.unconfirmed_sightings}
            unconfirmed
            label={t('hosts.unconfirmed_sightings', { count: detail.unconfirmed_sightings.length })}
          />
        </div>
      )}

      <h4>{t('hosts.ip_mac', { count: detail.ip_mac.length })}</h4>
      {detail.ip_mac.length ? (
        <TableScroll label={t('hosts.ip_mac', { count: detail.ip_mac.length })}>
          <table>
            <thead>
              <tr>
                <th>{t('hosts.col.address')}</th>
                <th>{t('hosts.col.switch')}</th>
                <th>{t('hosts.col.source')}</th>
                <th>{t('hosts.col.last_seen')}</th>
              </tr>
            </thead>
            <tbody>
              {detail.ip_mac.map((a) => (
                <tr key={`${a.address}-${a.source.record_id}`}>
                  <td>
                    <code>{a.address}</code> <OriginMark origin={a.origin} />
                    {!a.current && <span className="badge badge-stale"> {t('hosts.not_current')}</span>}
                  </td>
                  <td>{deviceName(a.source.device_id, a.source.device, t)}</td>
                  <td>
                    <code>{a.source.mib_object}</code>
                  </td>
                  <td>{formatTime(a.source.last_seen_at, lang)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      ) : (
        <p className="muted">{t('hosts.no_addresses')}</p>
      )}

      <h4>{t('hosts.history', { count: detail.history.length })}</h4>
      {detail.history.length ? (
        <TableScroll label={t('hosts.history', { count: detail.history.length })}>
          <table data-testid="history">
            <thead>
              <tr>
                <th>{t('hosts.col.kind')}</th>
                <th>{t('hosts.col.switch')}</th>
                <th>{t('hosts.col.where')}</th>
                <th>{t('hosts.col.first_seen')}</th>
                <th>{t('hosts.col.last_seen')}</th>
                <th>{t('hosts.col.state')}</th>
              </tr>
            </thead>
            <tbody>
              {detail.history.map((h) => (
                <tr key={`${h.table}-${h.record_id}`}>
                  <td>{t(`hosts.table.${h.table}`, { defaultValue: h.table })}</td>
                  <td>{deviceName(h.device_id, h.device_name, t)}</td>
                  <td>
                    {h.ip_address ? (
                      <code>{h.ip_address}</code>
                    ) : (
                      <>
                        {h.bridge_port !== null ? portName(h.port_name, h.bridge_port, t) : '—'}
                        {h.vlan_id !== null && <span className="muted"> · VLAN {h.vlan_id}</span>}
                      </>
                    )}
                  </td>
                  <td>{formatTime(h.first_seen_at, lang)}</td>
                  <td>{formatTime(h.last_seen_at, lang)}</td>
                  <td>
                    {t(h.present ? 'hosts.present' : 'hosts.absent')}
                    {h.stale && <span className="badge badge-stale"> {t('provenance.stale_short')}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      ) : (
        <p className="muted">{t('hosts.no_history')}</p>
      )}
    </section>
  )
}

// --- Page ---------------------------------------------------------------------------

type Search = { query: string | null; offset: number }

export function HostsPage() {
  const { t, i18n } = useTranslation()
  const lang = language(i18n)
  const [text, setText] = useState('')
  const [search, setSearch] = useState<Search>({ query: null, offset: 0 })
  const [page, setPage] = useState<Page<HostItem> | null>(null)
  const [problem, setProblem] = useState<'invalid' | 'load' | null>(null)
  const [detail, setDetail] = useState<HostDetail | null>(null)
  const [detailError, setDetailError] = useState(false)

  useEffect(() => {
    let current = true
    const body = { limit: PAGE_SIZE, offset: search.offset, ...(search.query === null ? {} : { query: search.query }) }
    api
      .post<Page<HostItem>>('/api/hosts/search', body)
      .then((reply) => current && setPage(reply))
      .catch((e) => {
        if (!current) return
        const invalid = e instanceof ApiError && e.problems.some((p) => p.reason === 'invalid_query')
        setProblem(invalid ? 'invalid' : 'load')
      })
    return () => {
      current = false
    }
  }, [search])

  const submit = (e: FormEvent) => {
    e.preventDefault()
    const value = text.trim()
    setDetail(null)
    setDetailError(false)
    if (value && !isHostQuery(value)) {
      setProblem('invalid') // refused here: the text is not sent
      return
    }
    setProblem(null)
    setPage(null)
    setSearch({ query: value || null, offset: 0 })
  }

  const open = (mac: string) => {
    setDetailError(false)
    api
      .post<HostDetail>('/api/hosts/detail', { mac })
      .then(setDetail)
      .catch(() => {
        setDetail(null)
        setDetailError(true)
      })
  }

  const move = (offset: number) => {
    setPage(null)
    setSearch((s) => ({ ...s, offset }))
  }

  return (
    <section>
      <h2>{t('hosts.title')}</h2>
      <p className="hint">{t('hosts.intro')}</p>
      <form className="host-search" role="search" onSubmit={submit}>
        <label>
          <span>{t('hosts.search_label')}</span>
          <input
            type="search"
            name="host-query"
            autoComplete="off"
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            maxLength={200}
            value={text}
            placeholder={t('hosts.search_placeholder')}
            onChange={(e) => setText(e.target.value)}
          />
        </label>
        <button type="submit">{t('hosts.search')}</button>
      </form>
      {problem === 'invalid' && (
        <p role="alert" className="warning" data-testid="invalid-query">
          {t('hosts.invalid_query')}
        </p>
      )}
      {problem === 'load' && <p role="alert">{t('errors.load')}</p>}
      {problem === null && page === null && <p>{t('common.loading')}</p>}
      {problem === null && page !== null && (
        <>
          <p data-testid="hosts-total">
            {search.query === null
              ? t('hosts.total', { count: page.total })
              : t('hosts.found', { count: page.total })}
          </p>
          {page.items.length > 0 && (
            <TableScroll label={t('hosts.title')}>
              <table className="hosts">
                <thead>
                  <tr>
                    <th>{t('hosts.col.mac')}</th>
                    <th>{t('hosts.col.addresses')}</th>
                    <th>{t('hosts.col.vlans')}</th>
                    <th>{t('hosts.col.location')}</th>
                    <th>{t('hosts.col.first_seen')}</th>
                    <th>{t('hosts.col.last_seen')}</th>
                  </tr>
                </thead>
                <tbody>
                  {page.items.map((host) => (
                    <tr key={host.mac} data-testid={`host-${host.mac}`} className={host.stale ? 'stale' : undefined}>
                      <td>
                        <button type="button" className="link" onClick={() => open(host.mac)}>
                          <code>{host.mac}</code>
                        </button>
                      </td>
                      <td>
                        <Addresses addresses={host.addresses} />
                      </td>
                      <td>{host.vlans.length ? host.vlans.map((v) => v.vlan_id).join(', ') : '—'}</td>
                      <LocationCell host={host} />
                      <td>{formatTime(host.first_seen_at, lang)}</td>
                      <td>{formatTime(host.last_seen_at, lang)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableScroll>
          )}
          {page.total > page.limit && (
            <p className="pager">
              <button type="button" disabled={page.offset === 0} onClick={() => move(Math.max(0, page.offset - page.limit))}>
                {t('hosts.previous')}
              </button>{' '}
              {t('hosts.range', {
                from: page.offset + 1,
                to: Math.min(page.offset + page.limit, page.total),
                total: page.total,
              })}{' '}
              <button
                type="button"
                disabled={page.offset + page.limit >= page.total}
                onClick={() => move(page.offset + page.limit)}
              >
                {t('hosts.next')}
              </button>
            </p>
          )}
        </>
      )}
      {detailError && <p role="alert">{t('errors.load')}</p>}
      {detail && <HostDetailPanel detail={detail} onClose={() => setDetail(null)} />}
    </section>
  )
}
