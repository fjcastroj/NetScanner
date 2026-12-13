/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Which status mark (refresh-ui-style D4) each API status is shown with. The
// word stays the translated status; the mark adds its icon and colour.
import type { MonitoredInterface, RunStatus } from './api'
import type { StatusState } from './StatusMark'

export const RUN_STATE: Record<RunStatus, StatusState> = {
  completed: 'ok',
  failed: 'error',
  interrupted: 'warning',
  pending: 'nodata',
  running: 'nodata',
}

export const MONITORING_STATE: Record<MonitoredInterface['status'], StatusState> = {
  current: 'ok',
  not_current: 'warning',
  no_sample: 'nodata',
}
