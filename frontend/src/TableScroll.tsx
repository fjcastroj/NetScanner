/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// The scroll container of a table that can be wider than its card. It is a
// named region in the Tab order, so keyboard users can reach it and scroll it
// with the arrow keys, and screen readers say what it holds (WCAG 2.1.1,
// 4.1.2; Modern Web Guidance, responsive-table). The name is the translated
// title of the table's card or section.
import type { ReactNode } from 'react'

export function TableScroll({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="table-scroll" role="region" aria-label={label} tabIndex={0}>
      {children}
    </div>
  )
}
