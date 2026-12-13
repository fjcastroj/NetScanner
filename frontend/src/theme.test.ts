/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// The visual foundation as a checked contract (refresh-ui-style D1, D2, D3):
// every semantic colour token points at a raw light value, the dark media
// block repoints it at the raw dark value, and every pair the interface
// draws meets WCAG 2.2 AA contrast in both modes. A failure names the pair.
/// <reference types="node" />
import { readFileSync } from 'node:fs'

import { describe, expect, it } from 'vitest'

// Read from disk, relative to the frontend folder where Vitest runs: its CSS
// handling empties `?raw` imports of CSS files, and under jsdom
// `import.meta.url` is not a file URL.
const css = readFileSync('src/index.css', 'utf8')
const viteConfig = readFileSync('vite.config.ts', 'utf8')

const SURFACES = ['bg', 'surface', 'surface-2'] as const
// Text and marks: 4.5:1 on every surface (WCAG 1.4.3).
const TEXT = [
  'text',
  'muted',
  'accent',
  'ok',
  'warn',
  'error',
  'nodata',
  'observed',
  'inferred',
  'netflow',
  'provisional',
  'warn-text', // also drawn on surfaces (the "probable" location mark)
] as const
// Control borders, focus and current-page indicators: 3:1 (WCAG 1.4.11).
const NON_TEXT = ['border-strong', 'focus'] as const
// Pairs drawn on a coloured background.
const ON = [
  ['accent-text', 'accent'],
  ['warn-text', 'warn-bg'],
] as const
const MODES = ['light', 'dark'] as const
type Mode = (typeof MODES)[number]

const ALL = [...SURFACES, ...TEXT, ...NON_TEXT, ...ON.flat()]

function rootBlock(): string {
  const start = css.indexOf(':root {')
  return css.slice(start, css.indexOf('\n}', start))
}

function darkBlock(): string {
  const media = css.indexOf('@media (prefers-color-scheme: dark)')
  return css.slice(media, css.indexOf('\n}', media))
}

function raw(name: string, mode: Mode): string {
  const match = new RegExp(`--c-${name}-${mode}:\\s*(#[0-9a-fA-F]{6});`).exec(rootBlock())
  if (!match) throw new Error(`missing raw token --c-${name}-${mode}`)
  return match[1]
}

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const v = parseInt(hex.slice(i, i + 2), 16) / 255
    return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

function contrast(a: string, b: string): number {
  const [x, y] = [luminance(a), luminance(b)]
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05)
}

function failures(pairs: [string, string][], minimum: number, mode: Mode): string[] {
  return pairs
    .map(([fg, bg]) => [fg, bg, contrast(raw(fg, mode), raw(bg, mode))] as const)
    .filter(([, , ratio]) => ratio < minimum)
    .map(([fg, bg, ratio]) => `${mode}: ${fg} on ${bg} is ${ratio.toFixed(2)}:1, needs ${minimum}:1`)
}

describe('contrast helper', () => {
  it('computes the WCAG ratio', () => {
    expect(contrast('#000000', '#ffffff')).toBeCloseTo(21, 5)
    expect(contrast('#777777', '#ffffff')).toBeCloseTo(4.48, 2)
  })
})

describe('colour tokens', () => {
  it('point at the raw light values on :root and at the raw dark values in the dark block', () => {
    const root = rootBlock()
    const dark = darkBlock()
    for (const name of ALL) {
      expect(root, `--${name} on :root`).toContain(`--${name}: var(--c-${name}-light);`)
      expect(dark, `--${name} in the dark block`).toContain(`--${name}: var(--c-${name}-dark);`)
    }
  })

  it('declare both colour schemes on the root', () => {
    expect(rootBlock()).toContain('color-scheme: light dark;')
  })

  for (const mode of MODES) {
    it(`meet 4.5:1 for text and marks on every surface in ${mode} mode`, () => {
      const pairs = TEXT.flatMap((fg) => SURFACES.map((bg) => [fg, bg] as [string, string]))
      expect(failures(pairs, 4.5, mode)).toEqual([])
    })

    it(`meet 3:1 for control borders and focus on every surface in ${mode} mode`, () => {
      const pairs = NON_TEXT.flatMap((fg) => SURFACES.map((bg) => [fg, bg] as [string, string]))
      expect(failures(pairs, 3, mode)).toEqual([])
    })

    it(`meet 4.5:1 for text on coloured backgrounds in ${mode} mode`, () => {
      expect(failures(ON.map(([fg, bg]) => [fg, bg]), 4.5, mode)).toEqual([])
    })
  }

  it('leave no fixed colour outside the token section', () => {
    const tokensEnd = css.indexOf('/* End of tokens */')
    expect(tokensEnd).toBeGreaterThan(0)
    expect(css.slice(tokensEnd).match(/#[0-9a-fA-F]{3,8}\b/g) ?? []).toEqual([])
  })
})

describe('motion and focus', () => {
  it('gives every focusable element the common focus ring, also in forced colours', () => {
    expect(css).toMatch(/:focus-visible\s*\{[^}]*outline: 2px solid var\(--focus\)/)
    expect(css).toMatch(/@media \(forced-colors: active\)\s*\{[^@]*:focus-visible[^}]*Highlight/)
  })

  it('declares transitions only when the user has no reduced-motion preference', () => {
    const outside = css.replace(/@media \(prefers-reduced-motion: no-preference\)\s*\{[\s\S]*?\n\}/g, '')
    expect(outside).not.toMatch(/\btransition\s*:/)
    expect(outside).not.toMatch(/\banimation\s*:/)
  })
})

describe('reflow', () => {
  it('bounds every repeated grid column by its container, so 320 px needs no horizontal scroll', () => {
    const repeated = css.match(/repeat\(auto-(?:fit|fill),[^;]*\)/g) ?? []
    expect(repeated.length).toBeGreaterThan(0)
    expect(repeated.filter((r) => !/minmax\(min\([^,]+, 100%\), 1fr\)/.test(r))).toEqual([])
  })

  it('wraps the header controls on a narrow screen instead of widening the page', () => {
    expect(css).toMatch(/\.header \{[^}]*flex-wrap: wrap;/)
    expect(css).toMatch(/\.header-tools \{[^}]*flex-wrap: wrap;[^}]*min-inline-size: 0;/)
    expect(css).toMatch(/\.user-menu \{[^}]*flex-wrap: wrap;[^}]*min-inline-size: 0;/)
    expect(css).toMatch(/\.user-name \{[^}]*overflow-wrap: anywhere;/)
    // No header control keeps to one line.
    expect(css).not.toMatch(/\.(header-tools|user-menu|language|status) \{[^}]*white-space: nowrap/)
  })

  it('gives a top table at least 24rem and keeps its key on one line except on the narrowest screens', () => {
    expect(css).toMatch(/\.traffic-tops \{[^}]*minmax\(min\(24rem, 100%\), 1fr\)/)
    expect(css).toMatch(/\n\.traffic-tops td:first-child \{\s*white-space: nowrap;\s*\}/)
    expect(css).toMatch(
      /@media \(max-width: 24rem\) \{\s*\.traffic-tops td:first-child \{\s*white-space: normal;\s*overflow-wrap: anywhere;/,
    )
  })

  it('keeps an interface name on one line and leaves room after the inferred-end circle', () => {
    expect(css).toMatch(/\n\.if-name \{\s*white-space: nowrap;\s*\}/)
    expect(css).toMatch(/\n\.legend-inferred-end \{\s*margin-inline-end: 0\.6rem;\s*\}/)
  })

  it('lets a mark in a table cell wrap between words instead of widening the table', () => {
    expect(css).toMatch(/\.badge \{[^}]*white-space: nowrap;/)
    expect(css).toMatch(/\ntd \.badge \{[^}]*white-space: normal;/)
    // Words stay whole: no breaking inside a word.
    expect(css).not.toMatch(/\.badge \{[^}]*(overflow-wrap|word-break)/)
  })

  it('narrows the share bar and the padding on narrow screens, after the rules it overrides', () => {
    const bar = css.indexOf('\n.bar {')
    const card = css.indexOf('\n.card {')
    const narrow = css.search(/@media \(max-width: 48rem\) \{\s*\.bar \{\s*width: 3\.5rem;/)
    expect(bar).toBeGreaterThan(0)
    expect(narrow).toBeGreaterThan(bar)
    expect(narrow).toBeGreaterThan(card)
    const block = css.slice(narrow, css.indexOf('\n}', narrow))
    expect(block).toMatch(/td,\s*th \{\s*padding-inline: var\(--space-2\);/)
    expect(block).toMatch(/\.card \{\s*padding-inline: var\(--space-3\);/)
  })
})

describe('declared browser support', () => {
  it('sets the build target explicitly', () => {
    expect(viteConfig).toMatch(/target:\s*\['chrome111', 'edge111', 'firefox114', 'safari16\.4'\]/)
  })
})
