/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// A status shown as an icon, a word and a colour (refresh-ui-style D4). The
// word is given by the caller, already translated; the icon is decorative and
// the colour only reinforces both.
import type { ReactNode } from 'react'

import { Icon } from './icons'

export type StatusState = 'ok' | 'warning' | 'error' | 'nodata'

export function StatusMark({ state, children }: { state: StatusState; children: ReactNode }) {
  return (
    <span className={`status-mark status-mark-${state}`}>
      <Icon name={state} />
      {children}
    </span>
  )
}
