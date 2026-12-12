/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

/// <reference types="node" />
// The scroll container of wide tables: a named region in the Tab order with
// the common focus ring, used by every table of the pages.
import { readdirSync, readFileSync } from 'node:fs'

import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'

import { TableScroll } from './TableScroll'

afterEach(cleanup)

describe('scroll container of a table', () => {
  it('is a region named by its label, in the Tab order, around the table', () => {
    render(
      <TableScroll label="Interfaces (2)">
        <table>
          <tbody>
            <tr>
              <td>ge-0/0/1</td>
            </tr>
          </tbody>
        </table>
      </TableScroll>,
    )
    const region = screen.getByRole('region', { name: 'Interfaces (2)' })
    expect(region.getAttribute('tabindex')).toBe('0')
    expect(region.classList.contains('table-scroll')).toBe(true)
    expect(region.querySelector('table')).not.toBeNull()
    region.focus()
    expect(document.activeElement).toBe(region)
  })

  it('scrolls horizontally and keeps a visible focus ring drawn inside', () => {
    const css = readFileSync('src/index.css', 'utf8')
    expect(css).toMatch(/\.table-scroll \{[^}]*overflow-x: auto;/)
    expect(css).toMatch(/\.table-scroll:focus-visible \{[^}]*outline-offset: -2px;/)
    // The colour and width come from the common ring, not from this rule.
    expect(css).not.toMatch(/\.table-scroll:focus-visible \{[^}]*outline: none/)
  })

  it('wraps every table of the pages', () => {
    const unwrapped: string[] = []
    for (const file of readdirSync('src/pages').filter((f) => f.endsWith('.tsx'))) {
      const lines = readFileSync(`src/pages/${file}`, 'utf8').split('\n')
      lines.forEach((line, i) => {
        if (line.includes('<table') && !lines[i - 1]?.includes('<TableScroll label={')) unwrapped.push(`${file}:${i + 1}`)
      })
    }
    expect(unwrapped).toEqual([])
  })
})
