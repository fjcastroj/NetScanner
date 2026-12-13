/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Status marks and icons (refresh-ui-style D4, D5): a state is a word, an icon
// hidden from assistive technologies and a colour class, never colour alone.
import { cleanup, render } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'

import { ICON_NAMES, iconDataUri } from './icons'
import en from './locales/en.json'
import es from './locales/es.json'
import { StatusMark, type StatusState } from './StatusMark'

afterEach(cleanup)

const STATES: StatusState[] = ['ok', 'warning', 'error', 'nodata']

describe('StatusMark', () => {
  for (const [language, texts] of [
    ['es', es],
    ['en', en],
  ] as const) {
    it(`shows the word and a hidden icon for every state in ${language}`, () => {
      for (const state of STATES) {
        const word = texts.state[state]
        const { container, unmount } = render(<StatusMark state={state}>{word}</StatusMark>)
        const mark = container.firstElementChild as HTMLElement
        expect(mark.textContent).toBe(word)
        expect(mark.classList).toContain(`status-mark-${state}`)
        const svg = mark.querySelector('svg')
        expect(svg?.getAttribute('aria-hidden')).toBe('true')
        expect(svg?.getAttribute('focusable')).toBe('false')
        unmount()
      }
    })
  }

  it('uses a different icon for each state', () => {
    const drawings = STATES.map((state) => {
      const { container, unmount } = render(<StatusMark state={state}>x</StatusMark>)
      const html = container.querySelector('svg')?.innerHTML
      unmount()
      return html
    })
    expect(new Set(drawings).size).toBe(STATES.length)
  })
})

describe('icon data URIs', () => {
  it('give an SVG image in the requested colour for every icon', () => {
    for (const name of ICON_NAMES) {
      const uri = iconDataUri(name, '#1d5fd6')
      expect(uri.startsWith('data:image/svg+xml,')).toBe(true)
      const svg = decodeURIComponent(uri.slice('data:image/svg+xml,'.length))
      expect(svg).toContain('xmlns="http://www.w3.org/2000/svg"')
      expect(svg).toContain('stroke="#1d5fd6"')
    }
  })

  it('refuses a colour that is not a hex value', () => {
    expect(() => iconDataUri('ok', 'red" onload="x')).toThrow()
  })
})
