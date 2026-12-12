/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Hosts per port in the device detail (add-host-location D11, web-ui spec
// RF-22). Loaded from its own route, like the neighbours, so a failure leaves
// the rest of the detail visible. Each port shows its role, marked inferred,
// with its signals on demand, its number of entries and hosts, and each host
// with its location kind. The latest forwarding-table attempt and the state
// of each table tell a switch without hosts apart from one whose tables are
// not available or did not answer; a port not checked against the interface
// stack, or VLANs not known without Q-BRIDGE-MIB, are said in words.
import { useEffect, useState } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'

import { api, type DeviceHostPort, type DeviceHosts, type EvidenceInput, type NeighborTable } from '../api'
import { formatTime } from '../Provenance'
import { TableScroll } from '../TableScroll'
import { EvidenceDetails, KindMark, RoleText } from './HostsPage'

export const FORWARDING_TABLES = [
  'BRIDGE-MIB::dot1dBasePortTable',
  'IF-MIB::ifStackTable',
  'Q-BRIDGE-MIB::dot1qTpFdbTable',
  'BRIDGE-MIB::dot1dTpFdbTable',
  'Q-BRIDGE-MIB::dot1qVlanCurrentTable',
]
const STACK_TABLE = 'IF-MIB::ifStackTable'
const Q_FDB_TABLE = 'Q-BRIDGE-MIB::dot1qTpFdbTable'
const BASE_PORT_TABLE = 'BRIDGE-MIB::dot1dBasePortTable'
const ANSWERED = ['ok', 'empty']
const NOT_AVAILABLE = ['not_available', 'not_bridge']

// Ports in natural order (ge-0/0/2 before ge-0/0/10); ports without a name last.
const naturally = new Intl.Collator('en', { numeric: true })

export function portOrder(a: DeviceHostPort, b: DeviceHostPort): number {
  if ((a.name === null) !== (b.name === null)) return a.name === null ? 1 : -1
  return naturally.compare(a.name ?? '', b.name ?? '') || naturally.compare(a.bridge_ports.join('.'), b.bridge_ports.join('.'))
}

function answered(state: NeighborTable | null | undefined): boolean {
  return state !== null && state !== undefined && ANSWERED.includes(state.outcome)
}

// Why a device lists no port: never queried, not a bridge or tables not
// supported, no answer, read only in part, failed, skipped by a load limit,
// or answered in full without learned entries. Only the last one is a switch
// without hosts.
export function emptyReason(view: DeviceHosts): string {
  const base = view.tables[BASE_PORT_TABLE]
  if (view.attempt === null) return 'never'
  if (NOT_AVAILABLE.includes(view.attempt.status) || base?.outcome === 'not_available') return 'not_available'
  if (view.attempt.status === 'complete') return 'no_entries'
  if (['partial', 'error', 'skipped'].includes(view.attempt.status)) return view.attempt.status
  return 'no_response'
}

// The category of a partial or failed query, or the load limit of a skipped
// one, in words, with its code.
export function attemptCause(detail: string | null, status: string, t: TFunction): string {
  if (!detail) return t('device_hosts.cause_unknown')
  const [kind] = detail.split(':')
  const words =
    status === 'skipped'
      ? t(`device_hosts.limit.${kind}`, { defaultValue: detail })
      : t(`device_hosts.category.${kind}`, { defaultValue: detail })
  return words === detail ? detail : `${words} (${detail})`
}

function PortSignals({ port }: { port: DeviceHostPort }) {
  const { t } = useTranslation()
  const signals: EvidenceInput[] = (port.evidence.inputs ?? []).slice(1).filter((i) => i.snapshot?.signal)
  return (
    <details className="provenance-details" data-testid="port-signals">
      <summary>{t('hosts.signals_title', { count: signals.length })}</summary>
      <ul className="fragments">
        {signals.map((input, i) => {
          const s = input.snapshot ?? {}
          return (
            <li key={i}>
              {t(`hosts.signal.${String(s.signal)}`, {
                defaultValue: String(s.signal),
                device: String(s.device ?? s.device_id ?? '—'),
                protocol: String(s.protocol ?? '').toUpperCase(),
                capabilities: Array.isArray(s.capabilities) ? s.capabilities.join(', ') : '',
              })}
              {s.member ? <span className="muted"> {t('hosts.on_member', { member: String(s.member) })}</span> : null}
            </li>
          )
        })}
      </ul>
      <EvidenceDetails evidence={port.evidence} />
    </details>
  )
}

function PortRow({ port }: { port: DeviceHostPort }) {
  const { t, i18n } = useTranslation()
  const language = i18n.resolvedLanguage ?? i18n.language
  const name = port.name ?? t('hosts.bridge_port', { n: port.bridge_ports.join(', ') })
  return (
    <tr data-testid={`port-${name}`}>
      <td>
        <strong>{name}</strong>
        {port.bridge_ports.length > 0 && (
          <div className="muted">{t('device_hosts.bridge_ports', { ports: port.bridge_ports.join(', ') })}</div>
        )}
      </td>
      <td>
        <RoleText role={port.role} reason={port.role_reason} />
        <PortSignals port={port} />
      </td>
      <td data-testid="entry-count">{port.entry_count}</td>
      <td data-testid="host-count">{port.host_count}</td>
      <td>
        {port.hosts.length > 0 && port.role !== 'access' && (
          <p className="muted" data-testid="hosts-through">
            {t('device_hosts.seen_through')}
          </p>
        )}
        {port.hosts.length === 0 ? (
          <span className="muted">{t('device_hosts.no_hosts_on_port')}</span>
        ) : (
          <ul className="plain">
            {port.hosts.map((h) => (
              <li key={h.mac} data-testid="port-host">
                <code>{h.mac}</code> <KindMark kind={h.kind} />
                {h.addresses.length > 0 && <span> {h.addresses.join(', ')}</span>}
                {h.vlans.length > 0 && (
                  <span className="muted"> · {t('hosts.vlans_list', { vlans: h.vlans.join(', ') })}</span>
                )}
                {!h.confirmed && (
                  <span className="badge badge-stale" data-testid="host-unconfirmed">
                    {' '}
                    {t('device_hosts.unconfirmed', { time: formatTime(h.last_seen_at, language) })}
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
      </td>
    </tr>
  )
}

function TableStates({ view }: { view: DeviceHosts }) {
  const { t, i18n } = useTranslation()
  const language = i18n.resolvedLanguage ?? i18n.language
  return (
    <details className="provenance-details" data-testid="forwarding-tables">
      <summary>{t('device_hosts.tables')}</summary>
      <ul>
        {FORWARDING_TABLES.map((name) => {
          const state = view.tables[name]
          return (
            <li key={name}>
              <code>{name}</code>:{' '}
              {state === null || state === undefined
                ? t('neighbors.outcome.never')
                : t('neighbors.table_state', {
                    outcome: t(`neighbors.outcome.${state.outcome}`, { defaultValue: state.outcome }),
                    time: formatTime(state.at, language),
                    run: state.run_id,
                  })}
            </li>
          )
        })}
      </ul>
    </details>
  )
}

export function HostsSection({ deviceId }: { deviceId: string }) {
  const { t } = useTranslation()
  const [view, setView] = useState<DeviceHosts | null>(null)
  const [failed, setFailed] = useState(false)

  // The page mounts the section with the device as key, so a new device
  // starts from an empty state without resetting it here.
  useEffect(() => {
    api
      .get<DeviceHosts>(`/api/devices/${encodeURIComponent(deviceId)}/hosts`)
      .then(setView)
      .catch(() => setFailed(true))
  }, [deviceId])

  const hostCount = view?.ports.reduce((n, p) => n + p.host_count, 0) ?? 0
  return (
    <div className="card" data-testid="device-hosts">
      <h3>{t('device_hosts.title', { ports: view?.ports.length ?? 0, hosts: hostCount })}</h3>
      {failed ? (
        <p className="warning" data-testid="device-hosts-error">
          {t('device_hosts.load_error')}
        </p>
      ) : view === null ? (
        <p>{t('common.loading')}</p>
      ) : (
        <>
          <p data-testid="attempt">
            {view.attempt === null
              ? t('device_hosts.attempt_never')
              : t('device_hosts.attempt', {
                  run: view.attempt.run_id,
                  status: t(`hosts.attempt.${view.attempt.status}`, { defaultValue: view.attempt.status }),
                })}
          </p>
          {view.ports.length === 0 ? (
            <p data-testid="device-hosts-empty" className={emptyReason(view) === 'no_entries' ? undefined : 'warning'}>
              {t(`device_hosts.empty.${emptyReason(view)}`, {
                cause: attemptCause(view.attempt?.detail ?? null, view.attempt?.status ?? '', t),
              })}
            </p>
          ) : (
            <>
              {view.attempt !== null && view.attempt.status !== 'complete' && (
                <p className="warning" data-testid="attempt-not-complete">
                  {t(`device_hosts.not_complete.${['partial', 'error', 'skipped'].includes(view.attempt.status) ? view.attempt.status : 'no_response'}`, {
                    cause: attemptCause(view.attempt.detail, view.attempt.status, t),
                  })}
                </p>
              )}
              {!answered(view.tables[STACK_TABLE]) && (
                <p className="warning" data-testid="stack-unverified">
                  {t('device_hosts.stack_unverified')}
                </p>
              )}
              {!answered(view.tables[Q_FDB_TABLE]) && (
                <p className="hint" data-testid="no-q-bridge">
                  {t('device_hosts.no_q_bridge')}
                </p>
              )}
              <TableScroll label={t('device_hosts.title', { ports: view.ports.length, hosts: hostCount })}>
                <table className="device-hosts">
                  <thead>
                    <tr>
                      <th>{t('hosts.col.port')}</th>
                      <th>{t('hosts.col.role')}</th>
                      <th>{t('device_hosts.col.entries')}</th>
                      <th>{t('device_hosts.col.hosts')}</th>
                      <th>{t('device_hosts.col.host_list')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...view.ports].sort(portOrder).map((p) => (
                      <PortRow key={`${p.interface_id ?? 'bp'}-${p.bridge_ports.join('.')}`} port={p} />
                    ))}
                  </tbody>
                </table>
              </TableScroll>
            </>
          )}
          <TableStates view={view} />
        </>
      )}
    </div>
  )
}
