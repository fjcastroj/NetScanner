/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Calls to the API of design D10. Errors keep only what the interface may
// show: the status, for 422 the field and reason of each problem, and for 429
// the retry time. No response body or exception text reaches the screen.
//
// add-admin-authentication D8: every request carries X-NetScanner-Request: 1
// (the cross-site check of D6), and a 401 notifies the application, which
// discards the data shown and returns to the login screen. A failed login
// answers 401 too; the login form handles that one itself.

export const REQUEST_HEADER = { 'X-NetScanner-Request': '1' }
export const LOGIN_URL = '/api/auth/login'

type Listener = () => void
const unauthorizedListeners = new Set<Listener>()

// Returns the function that removes the listener.
export function onUnauthorized(listener: Listener): () => void {
  unauthorizedListeners.add(listener)
  return () => unauthorizedListeners.delete(listener)
}

export type Problem = { field: string; reason: string }

export class ApiError extends Error {
  readonly status: number
  readonly problems: Problem[]
  readonly retryAfter: number | null
  // Numbers a 422 answer may add next to its problems, such as the count and
  // the ceiling of topology_limit (add-topology-view D6).
  readonly numbers: Record<string, number>

  constructor(
    status: number,
    problems: Problem[] = [],
    retryAfter: number | null = null,
    numbers: Record<string, number> = {},
  ) {
    super(`API error ${status}`)
    this.status = status
    this.problems = problems
    this.retryAfter = retryAfter
    this.numbers = numbers
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let response: Response
  try {
    response = await fetch(path, {
      method,
      headers: {
        Accept: 'application/json',
        ...REQUEST_HEADER,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new ApiError(0)
  }
  if (!response.ok) {
    let problems: Problem[] = []
    const numbers: Record<string, number> = {}
    if (response.status === 422) {
      try {
        const body = (await response.json()) as Record<string, unknown>
        const detail = body.detail
        if (Array.isArray(detail)) {
          problems = detail
            .filter((p): p is Problem => typeof p?.field === 'string' && typeof p?.reason === 'string')
            .map(({ field, reason }) => ({ field, reason }))
        }
        // Only numbers are kept: no text of the body reaches the screen.
        for (const [key, value] of Object.entries(body)) {
          if (typeof value === 'number' && Number.isFinite(value)) numbers[key] = value
        }
      } catch {
        // an unreadable body is reported by status only
      }
    }
    if (response.status === 401 && path !== LOGIN_URL) {
      unauthorizedListeners.forEach((listener) => listener())
    }
    const retry = Number(response.headers.get('Retry-After'))
    throw new ApiError(response.status, problems, response.status === 429 && retry > 0 ? retry : null, numbers)
  }
  return (await response.json()) as T
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  put: <T>(path: string, body: unknown) => request<T>('PUT', path, body),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, body),
}

// --- Types of the responses -------------------------------------------------

export type Ceilings = { max_depth: number; max_candidates: number; max_devices: number; max_datagrams: number }

export type DiscoverySettings = {
  seeds: string[]
  allowed_ranges: string[]
  exclusions: string[]
  max_depth: number
  follow_ip_mac: boolean
  max_candidates: number
  max_devices: number
  max_datagrams: number
  updated_at?: string
  ceilings?: Ceilings
}

export type CredentialDescription = {
  configured: boolean
  version: string | null
  user: string | null
  level: string | null
  auth_protocol: string | null
  priv_protocol: string | null
  updated_at: string | null
  usable: boolean
}

export type RunStatus = 'pending' | 'running' | 'completed' | 'failed' | 'interrupted'

export type Progress = {
  candidates: number
  reached_by: Record<string, number>
  devices: number
  new_devices: number
  without_answer: number
  reasons: Record<string, number>
  queries: number
}

export type Run = {
  id: number
  kind: string
  status: RunStatus
  requested_at: string
  started_at: string | null
  finished_at: string | null
  error_category: string | null
  summary?: { limits_reached?: string[] } | null
  progress?: Progress
}

export type Page<T> = { total: number; limit: number; offset: number; items: T[] }

export type EvidenceInput = { snapshot?: Record<string, unknown>; [key: string]: unknown }

export type Value = {
  value: unknown
  state: 'value' | 'absent' | 'unknown'
  origin?: 'observed' | 'inferred'
  method?: string | null
  source?: string
  query_id?: number
  run_id?: number
  seen_at?: string
  age_seconds?: number
  stale?: boolean
  evidence?: { inputs?: EvidenceInput[] } | null
}

export type DeviceSummary = {
  id: number
  management_address: string | null
  interface_count: number
  first_seen_at: string | null
  last_seen_at: string | null
  stale: boolean | null
  name: Value
  vendor: Value
  model: Value
  software_version: Value
}

export type Group = {
  first_seen_at: string
  last_seen_at: string
  stale: boolean
  presence: string
  source: string
  fields: Record<string, Value>
}

export type RecordItem = { id: number; groups: Record<string, Group | null>; [key: string]: unknown }

export type DeviceDetail = {
  id: number
  groups: Record<string, Group | null>
  addresses: RecordItem[]
  interfaces: RecordItem[]
}

// --- Monitoring (add-interface-polling D10) ----------------------------------

export type Origin = 'observed' | 'inferred'

export type OctetRate = {
  bits_per_second: number | null
  increment: number | null
  origin: Origin | null
  method: string | null
  flags: string[]
  reason: string | null
}

export type EventCount = {
  increment: number | null
  per_second: number | null
  origin: Origin | null
  method: string | null
  flags: string[]
  reason: string | null
}

export type RatePoint = {
  start: string
  end: string
  interval_s: number
  in_octets: OctetRate
  out_octets: OctetRate
  in_errors: EventCount
  out_errors: EventCount
  in_discards: EventCount
  out_discards: EventCount
  flags: string[]
}

export type MonitoringStatus = 'current' | 'not_current' | 'no_sample'

export type MonitoredInterface = {
  selection_id: number
  interface_id: number
  device_id: number
  device_name: string | null
  if_index: number
  if_name: string | null
  if_descr: string | null
  speed_bps: number | null
  counter_width: number | null
  latest_sample_at: string | null
  sample_age_s: number | null
  status: MonitoringStatus
  latest_rates: RatePoint | null
  // The latest pair is a gap: why there is no rate (a rule of D8).
  latest_rate_gap: { reason: string; start: string; end: string } | null
  latest_query: { outcome: string; error_category: string | null; started_at: string } | null
}

export type Monitoring = {
  items: MonitoredInterface[]
  consecutive_overruns: number
  max_interfaces: number
}

// --- Neighbours of a device (add-device-neighbors D8) --------------------------

export type NeighborTable = { outcome: string; indicator: string | null; at: string; run_id: number; query_id: number }

export type DeviceRef = { id: number; name: string | null }

export type MatchMethod = {
  method: string
  version: number
  evidence: { origin?: string; inputs?: EvidenceInput[] }
}

export type NeighborMatch = {
  status: 'linked' | 'conflict' | 'none'
  origin: Origin
  devices: (DeviceRef & { methods: MatchMethod[] })[]
}

export type AddressCandidacy = {
  address: string
  // "device", a skip reason, "unresolved" or "not_recorded"
  result: string
  run_id: number | null
  run_status: RunStatus | null
  run_requested_at: string | null
  reached_via: string | null
  depth: number | null
  found_from: DeviceRef | null
  device: DeviceRef | null
}

export type NeighborCandidacy = {
  reason: 'no_management_address' | 'management_addresses_unknown' | 'not_recorded' | null
  addresses: AddressCandidacy[]
}

export type NeighborItem = RecordItem & {
  protocol: 'lldp' | 'cdp'
  local_port_num: number
  remote_index: number
  local_port: {
    state: 'mapped' | 'unmapped' | 'not_evaluated'
    interface_id: number | null
    if_index: number | null
    if_name: string | null
    failure: string | null
  }
  chassis_subtype_name: string | null
  port_subtype_name: string | null
  capabilities: { raw: string | null; names: string[] | null; method: string; origin: Origin } | null
  man_addresses: string[] | null
  match: NeighborMatch
  candidacy: NeighborCandidacy | null
}

export type DeviceNeighbors = {
  device_id: number
  tables: Record<string, NeighborTable | null>
  items: NeighborItem[]
}

// --- Topology (add-topology-view D6) ------------------------------------------

export type TopologyNodeKind = 'managed' | 'unmanaged' | 'ambiguous'

export type TopologyEntry = {
  id: number
  device_id: number
  protocol: 'lldp' | 'cdp'
  last_seen_at: string | null
  stale: boolean
  presence: string | null
}

export type TopologyNode = {
  id: string
  kind: TopologyNodeKind
  device_id: number | null
  name: string | null
  names: string[]
  management_address: string | null
  role: string | null
  stale: boolean
  last_seen_at: string | null
  isolated: boolean
  neighbor_tables: Record<string, string | null>
  identity: { origin: string; method: string; version: number; evidence: unknown } | null
  candidates: { device_id: number; name: string | null; methods: { method: string; version: number }[] }[]
  entry_ids: number[]
  self_reports: number[]
  group: string | null
}

export type TopologyEnd = {
  node: string
  interface_id: number | null
  if_name: string | null
  port_id: string | null
  port_subtype: string | null
  local_port_num: number | null
  local_failure: string | null
}

export type TopologyLink = {
  id: string
  class: 'confirmed' | 'one_sided'
  ends: [TopologyEnd, TopologyEnd]
  entries: TopologyEntry[]
  identity: { end: number; origin: string | null; status: string; methods: { method: string; version: number }[] }[]
  methods: string[]
  mutual_ports_disagree: boolean
  stale: boolean
  origin: string
}

export type TopologyGroup = { id: string; device_id: number; kind: string; members: string[]; stale: boolean }

export type Topology = {
  generated_at: string
  stale_after_seconds: number
  counts: { nodes: number; links: number; groups: number }
  max_elements: number
  nodes: TopologyNode[]
  links: TopologyLink[]
  groups: TopologyGroup[]
}

export type Status = { authentication: boolean; admin_exists: boolean }
export type SessionInfo = { username: string; expires_at: string }

export const ACTIVE_STATUSES: RunStatus[] = ['pending', 'running']

// --- Traffic analysis (add-sflow-analysis D10) ----------------------------------

// A traffic value: sFlow estimates are always inferred; NetFlow values are
// observed only when every part was counted by the device
// (add-netflow-v5-input D7). The fields added for NetFlow are optional, so
// values without them read as sFlow.
export type FlowSource = 'sflow' | 'netflow'
export type FlowBasis = 'sampled' | 'counted' | 'apportioned'

export type ValuePart = {
  basis: FlowBasis
  bytes: number
  frames: number
  samples: number
  flows: number
  origin: 'observed' | 'inferred'
  method: string
}

export type Estimate = {
  bytes: number
  frames: number
  bits_per_second: number | null
  samples: number
  min_rate: number | null
  max_rate: number | null
  drops: number
  relative_error_95: number | null
  flags: string[]
  origin: 'inferred' | 'observed'
  method: string
  source?: FlowSource
  basis?: FlowBasis
  flows?: number
  observed_share?: number | null
  parts?: ValuePart[]
  provisional?: boolean | null
}

// A rate from two counter samples: observed, or a gap with its reason.
export type CounterRate = {
  bits_per_second: number | null
  reason?: string
  origin?: 'observed'
  method?: string
}

export type TrafficInterval = {
  start: string
  seconds: number
  in: Estimate
  out: Estimate
  counter: { in: CounterRate; out: CounterRate } | null
  provisional?: boolean | null
}

export type TrafficInterface = {
  if_index: number
  interface_id: number | null
  name: string | null
  in_inventory: boolean
  in: Estimate
  out: Estimate
  intervals: TrafficInterval[]
}

export type Attribution = { origin: 'observed' | 'inferred'; methods: string[] }

export type TrafficUsage = {
  from: string
  to: string
  devices: {
    device_id: number
    sys_name: string | null
    seconds: number
    interfaces: TrafficInterface[]
    source?: FlowSource
    attribution?: Attribution | null
  }[]
}

export type TrafficDimension = 'sender' | 'receiver' | 'protocol'

export type TrafficTop = {
  dimension: TrafficDimension
  items: (Estimate & { key: string })[]
  other: Estimate | null
  total_bytes: number
  source?: FlowSource
}

export type Deviation = {
  device_id: number
  sys_name: string | null
  dimension: TrafficDimension | 'interface'
  key: string
  interval_start: string
  bytes: number
  samples: number
  source?: FlowSource
  ratio?: number | null
  reason?: 'insufficient_samples' | 'short_baseline' | 'provisional'
  evidence?: { factor: number; mean_bytes: number; baseline_intervals: string[]; samples: number }
}

export type TrafficDeviations = {
  parameters: { factor: number; baseline_intervals: number; min_baseline: number; min_samples: number }
  deviations: Deviation[]
  insufficient: Deviation[]
}

export type AssignmentState = 'resolved' | 'unknown' | 'ambiguous' | 'out_of_scope'

export type TrafficStatus = {
  accepted: {
    interval_start: string
    device_id: number
    sys_name: string | null
    agent_address: string
    datagrams: number
    sequence_gaps: number
    source?: FlowSource
    listen_port?: number | null
    attribution?: { method: string; origin: 'observed' | 'inferred' }
    lost_flows?: number
    out_of_order?: number
    exporter_restarts?: number
    clock_offset_ms?: number | null
  }[]
  accepted_total: number
  drops_by_reason: Record<string, number>
  drops_by_protocol: Record<string, number>
  drops_by_port?: Record<string, Record<string, number>>
  assignments?: {
    port: number
    address: string
    state: AssignmentState
    device_id: number | null
    sys_name: string | null
    assignment_mismatch: number
  }[]
  lost_flows?: number
}

// --- End hosts (add-host-location D10, D11) -----------------------------------

// The table and query of an observed value of a host: its IP-MAC entry, VLAN
// or forwarding entry.
export type HostSource = {
  table: string
  record_id: number
  device_id: number
  device: string | null
  mib_object: string
  query_id: number
  first_seen_at: string
  last_seen_at: string
  present: boolean
  stale: boolean
  origin: Origin
  method: string | null
}

export type HostAddress = { address: string; current: boolean; stale: boolean; origin: Origin; source: HostSource }

export type HostVlan = { vlan_id: number; origin: Origin; source: HostSource }

export type LocationKind = 'direct' | 'probable' | 'not_located'

export type HostCandidate = {
  device_id: number
  device_name: string | null
  port_interface_id: number | null
  port_name: string | null
  bridge_port: number
  role: string
  vlans: number[]
  last_seen_at: string
  entry_ids: number[]
  unconfirmed: boolean
  // The attempt status of the switch, for an unconfirmed candidate.
  reason: string | null
}

export type HostEvidence = {
  method?: string
  method_version?: number
  inputs?: EvidenceInput[]
  truncated?: boolean
  omitted?: Record<string, number>
  omitted_by_reason?: Record<string, number>
  [key: string]: unknown
}

export type HostLocation = {
  kind: LocationKind
  origin: Origin
  method: string | null
  reason: string
  flags: string[]
  candidates: HostCandidate[]
  // Only in a host's detail:
  unconfirmed_candidates?: HostCandidate[]
  unconfirmed_devices?: number[]
  age_seconds?: number | null
  evidence?: HostEvidence | null
}

export type HostItem = {
  mac: string
  addresses: HostAddress[]
  vlans: HostVlan[]
  location: HostLocation
  first_seen_at: string
  last_seen_at: string
  stale: boolean
}

export type RoleSignal = {
  signal: string
  interface_id: number
  member: string | null
  table: string
  record_id: number
  detail: Record<string, unknown>
}

export type PortRoleInfo = {
  role: string
  reason: string | null
  origin: Origin
  method: string
  signals: RoleSignal[]
  members: { interface_id: number | null; record_id: number; name: string | null }[]
}

export type HostSighting = {
  entry_id: number
  device_id: number
  device: string | null
  bridge_port: number
  bridge_interface: string | null
  port_interface_id: number | null
  port: string | null
  vlan_id: number | null
  stack_failure: string | null
  first_seen_at: string
  last_seen_at: string
  origin: Origin
  confirmed: boolean
  confirmed_run_id: number | null
  attempt_status: string
  attempt_detail: string | null
  role: PortRoleInfo
}

export type HostHistoryEntry = {
  table: string
  record_id: number
  device_id: number
  device_name: string | null
  first_seen_at: string
  last_seen_at: string
  present: boolean
  stale: boolean
  bridge_port: number | null
  port_name: string | null
  vlan_id: number | null
  ip_address: string | null
}

export type HostDetail = HostItem & {
  sightings: HostSighting[]
  unconfirmed_sightings: HostSighting[]
  ip_mac: HostAddress[]
  history: HostHistoryEntry[]
}

export type PortHost = {
  mac: string
  kind: LocationKind
  addresses: string[]
  vlans: number[]
  confirmed: boolean
  last_seen_at: string
}

export type DeviceHostPort = {
  interface_id: number | null
  name: string | null
  bridge_ports: number[]
  role: string
  role_reason: string | null
  origin: Origin
  method: string
  evidence: HostEvidence
  entry_count: number
  host_count: number
  hosts: PortHost[]
}

export type DeviceHosts = {
  device_id: number
  attempt: { run_id: number; status: string; query_id: number | null; detail: string | null } | null
  tables: Record<string, NeighborTable | null>
  ports: DeviceHostPort[]
}
