/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Neighbours of a device in its detail page (add-device-neighbors D10, web-ui
// spec RF-11 RF-29). Loaded from its own route, so a failure leaves the rest
// of the detail visible. Capabilities are shown as translated names, never as
// the hexadecimal value, which stays in the provenance details. A match with
// the inventory is always marked as inferred, with its methods and evidence
// on demand; an unlinked neighbour shows its candidacy result or why it was
// never a candidate.
import { useEffect, useState } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'

import {
  api,
  type AddressCandidacy,
  type DeviceNeighbors,
  type DeviceRef,
  type MatchMethod,
  type NeighborItem,
  type NeighborTable,
  type Value,
} from '../api'
import { displayValue, formatTime, Provenance } from '../Provenance'
import { TableScroll } from '../TableScroll'

const TABLES = ['LLDP-MIB::lldpRemTable', 'LLDP-MIB::lldpRemManAddrTable', 'CISCO-CDP-MIB::cdpCacheTable']

function field(item: NeighborItem, group: string, name: string): Value | undefined {
  return item.groups[group]?.fields[name]
}

function deviceLabel(device: DeviceRef, t: TFunction): string {
  return device.name ?? t('device.title', { id: device.id })
}

export function capabilityName(name: string, t: TFunction): string {
  const bit = /^bit-(\d+)$/.exec(name)
  if (bit) return t('neighbors.capability_bit', { n: bit[1] })
  return t(`neighbors.capability.${name}`, { defaultValue: name })
}

function Capabilities({ item }: { item: NeighborItem }) {
  const { t } = useTranslation()
  const value = field(item, 'entry', 'remote_capabilities')
  const caps = item.capabilities
  if (!value || !caps || caps.names === null) return <>{value ? displayValue(value) : '—'}</>
  const text = caps.names.length ? caps.names.map((n) => capabilityName(n, t)).join(', ') : t('neighbors.no_capabilities')
  return (
    <span data-testid="capabilities">
      {text} <Provenance value={{ ...value, method: caps.method }} raw={caps.raw ?? undefined} />
    </span>
  )
}

function LocalPortCell({ item }: { item: NeighborItem }) {
  const { t } = useTranslation()
  const port = item.local_port
  const map = field(item, 'local_map', 'local_interface_id')
  let text: string
  if (port.state === 'mapped') text = port.if_name ?? `ifIndex ${String(port.if_index)}`
  else if (port.state === 'unmapped')
    text = t(`neighbors.local_failure.${port.failure ?? 'other'}`, {
      defaultValue: t('neighbors.local_failure.other'),
      port: item.local_port_num,
    })
  else text = t('neighbors.local_not_evaluated', { port: item.local_port_num })
  return (
    <td data-testid="local-port">
      {text} {map && <Provenance value={map} />}
    </td>
  )
}

function Subtyped({ item, name, subtype }: { item: NeighborItem; name: string; subtype: string | null }) {
  const { t } = useTranslation()
  const value = field(item, 'entry', name)
  if (!value) return <>—</>
  return (
    <>
      {displayValue(value)}
      {subtype && <span className="subtype"> ({t(`neighbors.subtype.${subtype}`, { defaultValue: subtype })})</span>}{' '}
      <Provenance value={value} />
    </>
  )
}

function MethodList({ methods }: { methods: MatchMethod[] }) {
  const { t } = useTranslation()
  return (
    <details className="provenance-details">
      <summary>{t('neighbors.match_details')}</summary>
      <dl>
        {methods.map((m) => (
          <div key={m.method}>
            <dt>
              {t(`neighbors.method.${m.method}`, { defaultValue: m.method })}{' '}
              <code>
                {m.method} v{m.version}
              </code>
            </dt>
            <dd>
              <ul className="fragments">
                {(m.evidence.inputs ?? []).map((input, i) => (
                  <li key={i}>
                    <code>
                      {String(input.table ?? '')}: {JSON.stringify(input.snapshot ?? {})}
                    </code>
                  </li>
                ))}
              </ul>
            </dd>
          </div>
        ))}
      </dl>
    </details>
  )
}

function AddressResult({ a }: { a: AddressCandidacy }) {
  const { t, i18n } = useTranslation()
  const language = i18n.resolvedLanguage ?? i18n.language
  let result: string
  if (a.result === 'device' && a.device) result = t('neighbors.result.device', { device: deviceLabel(a.device, t) })
  else if (a.result === 'unresolved' || a.result === 'not_recorded') result = t(`neighbors.result.${a.result}`)
  else result = t(`reasons.${a.result}`, { defaultValue: a.result })
  const via =
    a.reached_via === null
      ? null
      : a.reached_via === 'seed'
        ? t('neighbors.via_seed')
        : t('neighbors.via', {
            protocol: t(`neighbors.reached.${a.reached_via}`, { defaultValue: a.reached_via }),
            device: a.found_from ? deviceLabel(a.found_from, t) : '—',
            depth: a.depth,
          })
  return (
    <li data-testid="candidacy-address">
      <code>{a.address}</code>: <strong>{result}</strong>
      {a.run_id !== null && (
        <span className="muted">
          {' '}
          ·{' '}
          {t('neighbors.in_run', {
            run: a.run_id,
            status: t(`runs.${a.run_status ?? 'pending'}`),
            time: formatTime(a.run_requested_at, language),
          })}
          {via && ` · ${via}`}
        </span>
      )}
    </li>
  )
}

function MatchCell({ item }: { item: NeighborItem }) {
  const { t } = useTranslation()
  const { match, candidacy } = item
  if (match.status === 'linked') {
    const [device] = match.devices
    return (
      <td data-testid="match">
        <Link to={`/devices/${device.id}`}>{deviceLabel(device, t)}</Link>{' '}
        <span className="badge badge-inferred">{t('provenance.inferred')}</span>{' '}
        <span className="muted">
          {device.methods.map((m) => t(`neighbors.method.${m.method}`, { defaultValue: m.method })).join(' + ')}
        </span>
        <p className="hint">{t('neighbors.inferred_notice')}</p>
        <MethodList methods={device.methods} />
      </td>
    )
  }
  if (match.status === 'conflict') {
    return (
      <td data-testid="match">
        <strong className="warning">{t('neighbors.conflict')}</strong>{' '}
        <span className="badge badge-inferred">{t('provenance.inferred')}</span>
        <ul>
          {match.devices.map((d) => (
            <li key={d.id}>
              <Link to={`/devices/${d.id}`}>{deviceLabel(d, t)}</Link>{' '}
              <span className="muted">
                {d.methods.map((m) => t(`neighbors.method.${m.method}`, { defaultValue: m.method })).join(' + ')}
              </span>
              <MethodList methods={d.methods} />
            </li>
          ))}
        </ul>
      </td>
    )
  }
  return (
    <td data-testid="match">
      <span>{t('neighbors.not_linked')}</span>
      {candidacy?.reason ? (
        <p data-testid="never-candidate">{t(`neighbors.never.${candidacy.reason}`)}</p>
      ) : null}
      {candidacy && candidacy.addresses.length > 0 && (
        <ul className="candidacy">
          {candidacy.addresses.map((a) => (
            <AddressResult key={a.address} a={a} />
          ))}
        </ul>
      )}
    </td>
  )
}

function Addresses({ item }: { item: NeighborItem }) {
  const { t } = useTranslation()
  const value = field(item, 'man_addr', 'man_addresses')
  if (item.man_addresses === null) return <>{t('provenance.unknown')}</>
  return (
    <>
      {item.man_addresses.length ? item.man_addresses.join(', ') : t('neighbors.no_addresses')}{' '}
      {value && <Provenance value={value} />}
    </>
  )
}

function TableStates({ tables }: { tables: Record<string, NeighborTable | null> }) {
  const { t, i18n } = useTranslation()
  const language = i18n.resolvedLanguage ?? i18n.language
  return (
    <ul data-testid="table-states">
      {TABLES.map((name) => {
        const state = tables[name]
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
  )
}

function Row({ item }: { item: NeighborItem }) {
  const { t } = useTranslation()
  const entry = item.groups.entry
  const name = field(item, 'entry', 'remote_sys_name')
  const sysDesc = field(item, 'entry', 'remote_sys_desc')
  const portDesc = field(item, 'entry', 'remote_port_desc')
  return (
    <tr data-testid={`neighbor-${item.id}`} className={entry?.stale ? 'stale' : undefined}>
      <td>
        {t(`neighbors.protocol.${item.protocol}`)}
        {entry?.stale && <span className="badge badge-stale"> {t('provenance.stale_short')}</span>}
        {entry?.presence === 'absent' && <span className="badge badge-stale"> {t('neighbors.absent')}</span>}
      </td>
      <LocalPortCell item={item} />
      <td>
        {name ? (
          <>
            <strong>{displayValue(name)}</strong> <Provenance value={name} />
          </>
        ) : (
          '—'
        )}
        {sysDesc && sysDesc.state === 'value' && <div className="muted">{displayValue(sysDesc)}</div>}
      </td>
      <td>
        <Subtyped item={item} name="remote_chassis_id" subtype={item.chassis_subtype_name} />
      </td>
      <td>
        <Subtyped item={item} name="remote_port_id" subtype={item.port_subtype_name} />
        {portDesc && portDesc.state === 'value' && <div className="muted">{displayValue(portDesc)}</div>}
      </td>
      <td>
        <Capabilities item={item} />
      </td>
      <td>
        <Addresses item={item} />
      </td>
      <MatchCell item={item} />
    </tr>
  )
}

export function NeighborsSection({ deviceId }: { deviceId: string }) {
  const { t } = useTranslation()
  const [view, setView] = useState<DeviceNeighbors | null>(null)
  const [failed, setFailed] = useState(false)

  // The page mounts the section with the device as key, so a new device
  // starts from an empty state without resetting it here.
  useEffect(() => {
    api
      .get<DeviceNeighbors>(`/api/devices/${encodeURIComponent(deviceId)}/neighbors`)
      .then(setView)
      .catch(() => setFailed(true))
  }, [deviceId])

  return (
    <div className="card" data-testid="neighbors">
      <h3>{t('neighbors.title', { count: view?.items.length ?? 0 })}</h3>
      {failed ? (
        <p className="warning" data-testid="neighbors-error">
          {t('neighbors.load_error')}
        </p>
      ) : view === null ? (
        <p>{t('common.loading')}</p>
      ) : view.items.length === 0 ? (
        <>
          <p>{t('neighbors.none')}</p>
          <TableStates tables={view.tables} />
        </>
      ) : (
        <TableScroll label={t('neighbors.title', { count: view.items.length })}>
          <table className="neighbors">
            <thead>
              <tr>
                <th>{t('neighbors.col.protocol')}</th>
                <th>{t('neighbors.col.local_port')}</th>
                <th>{t('neighbors.col.system')}</th>
                <th>{t('neighbors.col.chassis')}</th>
                <th>{t('neighbors.col.remote_port')}</th>
                <th>{t('neighbors.col.capabilities')}</th>
                <th>{t('neighbors.col.addresses')}</th>
                <th>{t('neighbors.col.match')}</th>
              </tr>
            </thead>
            <tbody>
              {view.items.map((item) => (
                <Row key={item.id} item={item} />
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
    </div>
  )
}
