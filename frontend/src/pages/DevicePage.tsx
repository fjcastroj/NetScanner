/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Device detail (RF-11, RF-29): attribute groups, addresses and interfaces,
// every value with its origin, age and staleness, method and source on demand.
// Each interface has a monitoring switch (RF-07): its state comes from the
// monitoring list, and a refusal at the ceiling turns it back off with the
// maximum number of monitored interfaces. The neighbours section loads on
// its own (add-device-neighbors D10), and so does the hosts per port section
// (add-host-location D11).
import { useEffect, useState } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { Link, useParams } from 'react-router'

import {
  api,
  ApiError,
  type DeviceDetail,
  type Group,
  type Monitoring,
  type RecordItem,
  type Value,
} from '../api'
import { displayValue, Provenance } from '../Provenance'
import { TableScroll } from '../TableScroll'
import { HostsSection } from './HostsSection'
import { NeighborsSection } from './NeighborsSection'

const DEVICE_GROUPS = ['system', 'chassis', 'vendor', 'model'] as const
const INTERFACE_COLUMNS: [string, string][] = [
  ['base', 'if_descr'],
  ['ext', 'if_name'],
  ['base', 'if_type'],
  ['speed', 'speed_bps'],
  ['base', 'admin_status'],
  ['base', 'oper_status'],
  ['base', 'phys_address'],
]

const VENDOR_STATUSES = ['known', 'generic_agent', 'not_in_registry']

// sysUpTime is in hundredths of a second (TimeTicks).
export function uptimeParts(ticks: number): { days: number; hours: number; minutes: number } {
  const minutesTotal = Math.floor(ticks / 6_000)
  return {
    days: Math.floor(minutesTotal / 1_440),
    hours: Math.floor((minutesTotal % 1_440) / 60),
    minutes: minutesTotal % 60,
  }
}

// Text shown for a field, and the raw value when the text is a translation
// or a conversion of it (the raw value stays in the provenance details).
function shown(field: string, value: Value, t: TFunction): { text: string; raw?: string } {
  if (value.state !== 'value') return { text: displayValue(value) }
  if (field === 'vendor_status' && VENDOR_STATUSES.includes(String(value.value))) {
    return { text: t(`vendor_status.${String(value.value)}`), raw: String(value.value) }
  }
  if (field === 'sys_uptime' && typeof value.value === 'number') {
    return { text: t('device.uptime', uptimeParts(value.value)), raw: String(value.value) }
  }
  return { text: displayValue(value) }
}

function GroupTable({ name, group }: { name: string; group: Group | null }) {
  const { t } = useTranslation()
  return (
    <div className="card">
      <h3>{t(`device.groups.${name}`)}</h3>
      {group === null ? (
        <p>{t('device.not_collected')}</p>
      ) : (
        <TableScroll label={t(`device.groups.${name}`)}>
          <table>
            <tbody>
              {Object.entries(group.fields).map(([field, value]) => {
                const { text, raw } = shown(field, value, t)
                return (
                  <tr key={field}>
                    <th scope="row">{t(`fields.${field}`, { defaultValue: field })}</th>
                    <td data-field={field}>
                      {text} <Provenance value={value} raw={raw} />
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </TableScroll>
      )}
    </div>
  )
}

function cell(record: RecordItem, group: string, field: string) {
  const value = record.groups[group]?.fields[field]
  if (!value) return <td key={`${group}.${field}`}>—</td>
  return (
    <td key={`${group}.${field}`}>
      {displayValue(value)} <Provenance value={value} />
    </td>
  )
}

type MonitoringState = { monitored: Set<number>; max: number }

function MonitoringSwitch({
  interfaceId,
  label,
  state,
  onChange,
}: {
  interfaceId: number
  label: string
  state: MonitoringState | null
  onChange: (interfaceId: number, monitored: boolean) => Promise<void>
}) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const checked = state?.monitored.has(interfaceId) ?? false
  return (
    <label className="switch">
      <input
        type="checkbox"
        role="switch"
        aria-label={t('device.monitoring_switch', { name: label })}
        checked={checked}
        disabled={state === null || busy}
        onChange={(e) => {
          setBusy(true)
          void onChange(interfaceId, e.target.checked).finally(() => setBusy(false))
        }}
      />
      <span className="switch-text">{t(checked ? 'device.monitoring_on' : 'device.monitoring_off')}</span>
    </label>
  )
}

export function DevicePage() {
  const { t } = useTranslation()
  const { id } = useParams()
  const [device, setDevice] = useState<DeviceDetail | null>(null)
  const [error, setError] = useState<'not_found' | 'load' | null>(null)
  const [monitoring, setMonitoring] = useState<MonitoringState | null>(null)
  const [monitoringError, setMonitoringError] = useState<string | null>(null)

  useEffect(() => {
    api
      .get<DeviceDetail>(`/api/devices/${encodeURIComponent(id ?? '')}`)
      .then(setDevice)
      .catch((e) => setError(e instanceof ApiError && e.status === 404 ? 'not_found' : 'load'))
    api
      .get<Monitoring>('/api/monitoring')
      .then((reply) =>
        setMonitoring({ monitored: new Set(reply.items.map((i) => i.interface_id)), max: reply.max_interfaces }),
      )
      .catch(() => setMonitoringError(t('errors.load')))
  }, [id, t])

  const setMonitored = async (interfaceId: number, monitored: boolean) => {
    const apply = (on: boolean) =>
      setMonitoring((current) => {
        if (current === null) return current
        const next = new Set(current.monitored)
        if (on) next.add(interfaceId)
        else next.delete(interfaceId)
        return { ...current, monitored: next }
      })
    setMonitoringError(null)
    apply(monitored)
    try {
      await api.put(`/api/interfaces/${interfaceId}/monitoring`, { monitored })
    } catch (e) {
      apply(!monitored) // the switch shows the state that is stored
      const limit = e instanceof ApiError && e.problems.some((p) => p.reason === 'monitor_limit')
      setMonitoringError(limit ? t('device.monitor_limit', { max: monitoring?.max ?? '—' }) : t('errors.save'))
    }
  }

  if (error) return <p role="alert">{t(error === 'not_found' ? 'device.not_found' : 'errors.load')}</p>
  if (device === null) return <p>{t('common.loading')}</p>
  const name = device.groups.system?.fields.sys_name
  return (
    <section>
      <p>
        <Link to="/devices">{t('device.back')}</Link>
      </p>
      <h2>{name && name.state === 'value' ? displayValue(name) : t('device.title', { id: device.id })}</h2>
      <div className="cards">
        {DEVICE_GROUPS.map((g) => (
          <GroupTable key={g} name={g} group={device.groups[g] ?? null} />
        ))}
      </div>
      <div className="card">
        <h3>{t('device.addresses', { count: device.addresses.length })}</h3>
        <TableScroll label={t('device.addresses', { count: device.addresses.length })}>
          <table>
            <thead>
              <tr>
                <th>{t('device.address')}</th>
                <th>{t('device.address_source')}</th>
                <th>{t('fields.if_index')}</th>
              </tr>
            </thead>
            <tbody>
              {device.addresses.map((a) => (
                <tr key={a.id}>
                  <td>{String(a.address)}</td>
                  <td>{t(`device.source.${String(a.source)}`, { defaultValue: String(a.source) })}</td>
                  {cell(a, 'address', 'if_index')}
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      </div>
      <NeighborsSection key={device.id} deviceId={String(device.id)} />
      <HostsSection key={`hosts-${device.id}`} deviceId={String(device.id)} />
      <div className="card">
        <h3>{t('device.interfaces', { count: device.interfaces.length })}</h3>
        {monitoringError && (
          <p role="alert" className="warning">
            {monitoringError}
          </p>
        )}
        <TableScroll label={t('device.interfaces', { count: device.interfaces.length })}>
          <table className="interfaces">
            <thead>
              <tr>
                <th>{t('fields.if_index')}</th>
                {INTERFACE_COLUMNS.map(([, field]) => (
                  <th key={field}>{t(`fields.${field}`, { defaultValue: field })}</th>
                ))}
                <th>{t('device.monitoring')}</th>
              </tr>
            </thead>
            <tbody>
              {device.interfaces.map((i) => {
                const ifName = i.groups.ext?.fields.if_name
                const ifDescr = i.groups.base?.fields.if_descr
                const label = [ifName, ifDescr].find((v) => v && v.state === 'value')
                return (
                  <tr key={i.id}>
                    <td>{String(i.if_index)}</td>
                    {INTERFACE_COLUMNS.map(([group, field]) => cell(i, group, field))}
                    <td>
                      <MonitoringSwitch
                        interfaceId={i.id}
                        label={label ? displayValue(label) : `ifIndex ${String(i.if_index)}`}
                        state={monitoring}
                        onChange={setMonitored}
                      />
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </TableScroll>
      </div>
    </section>
  )
}
