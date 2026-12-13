/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// The Cytoscape style of the topology map (refresh-ui-style D8), built from
// the CSS colour tokens so the map follows light and dark mode. Shapes, border
// styles, line styles and end marks, not colour alone, tell the types apart:
// - nodes are cards with an icon per type: managed (solid accent border),
//   unmanaged (thin border), ambiguous (double border), collapsed group,
//   isolated (dashed border), stale (faded); expanded groups are containers
//   with a dashed outline and their label under them;
// - links have right angles: confirmed (thick solid), seen from one side
//   (dashed), mutual report with different ports (dotted); an end whose
//   identity is inferred has a hollow circle; a link between rows has its own
//   routed path, so no two links share a stretch; a link between two nodes of
//   the same row is an arc over the row, so it does not cross the cards between.
import { iconDataUri, type IconName } from '../icons'
import { CARD } from './elements'

export const THEME_TOKENS = [
  'surface',
  'surface-2',
  'text',
  'muted',
  'border-strong',
  'accent',
  'ok',
  'warn',
  'error',
  'netflow',
] as const

export type Theme = Record<(typeof THEME_TOKENS)[number], string>

// Used only when a token cannot be read (no stylesheet, as under jsdom).
const FALLBACK_DARK = '#000000'
const FALLBACK_LIGHT = '#ffffff'

const HEX = /^#[0-9a-fA-F]{6}$/

export function readTheme(root: Element = document.documentElement): Theme {
  const computed = getComputedStyle(root)
  const theme = {} as Theme
  for (const token of THEME_TOKENS) {
    const value = computed.getPropertyValue(`--${token}`).trim()
    theme[token] = HEX.test(value) ? value : token.startsWith('surface') ? FALLBACK_LIGHT : FALLBACK_DARK
  }
  return theme
}

const NODE_ICONS: Record<string, IconName> = {
  managed: 'devices',
  unmanaged: 'neighbor',
  ambiguous: 'ambiguous',
  group: 'group',
}

// The label size of a card, in model units: on screen it is this times the zoom.
export const LABEL_FONT = 13

export function mapStyle(theme: Theme) {
  const icon = (kind: string) => iconDataUri(NODE_ICONS[kind], theme.text)
  return [
    {
      selector: 'node',
      style: {
        shape: 'round-rectangle',
        width: CARD.width,
        height: CARD.height,
        'background-color': theme.surface,
        'border-width': 1,
        'border-style': 'solid',
        'border-color': theme['border-strong'],
        label: 'data(label)',
        color: theme.text,
        'font-size': LABEL_FONT,
        'text-wrap': 'wrap',
        'text-max-width': CARD.width - 52,
        'text-valign': 'center',
        'text-halign': 'center',
        'text-justification': 'left',
        'text-margin-x': 14,
        'background-width': 20,
        'background-height': 20,
        'background-position-x': 12,
        'background-position-y': '50%',
        'background-clip': 'none',
      },
    },
    { selector: 'node.managed', style: { 'background-image': icon('managed'), 'border-width': 2, 'border-color': theme.accent } },
    { selector: 'node.unmanaged', style: { 'background-image': icon('unmanaged') } },
    {
      selector: 'node.ambiguous',
      style: { 'background-image': icon('ambiguous'), 'border-width': 4, 'border-style': 'double', 'border-color': theme.warn },
    },
    { selector: 'node.group', style: { 'background-image': icon('group'), 'border-width': 2, 'border-color': theme.netflow } },
    { selector: 'node.isolated', style: { 'border-style': 'dashed', 'border-width': 3, 'border-color': theme.error } },
    {
      selector: 'node.group-container',
      style: {
        shape: 'round-rectangle',
        'background-color': theme['surface-2'],
        'background-opacity': 0.6,
        'border-width': 1.5,
        'border-style': 'dashed',
        'border-color': theme.netflow,
        // The label is under the box: links come in from above, so none crosses it.
        'text-valign': 'bottom',
        'text-halign': 'center',
        'text-margin-x': 0,
        'text-margin-y': 6,
        'text-justification': 'center',
        padding: 14,
        'font-weight': 600,
      },
    },
    {
      selector: 'edge',
      style: {
        width: 2,
        'curve-style': 'taxi',
        'taxi-direction': 'downward',
        'taxi-turn': '50%',
        'line-color': theme.muted,
        'source-arrow-color': theme.muted,
        'target-arrow-color': theme.muted,
        'arrow-scale': 1.1,
      },
    },
    {
      selector: 'edge.confirmed',
      style: { 'line-style': 'solid', width: 3.5, 'line-color': theme.ok, 'source-arrow-color': theme.ok, 'target-arrow-color': theme.ok },
    },
    { selector: 'edge.one-sided', style: { 'line-style': 'dashed', 'line-dash-pattern': [7, 5] } },
    {
      selector: 'edge.disagree',
      style: { 'line-style': 'dotted', 'line-color': theme.warn, 'source-arrow-color': theme.warn, 'target-arrow-color': theme.warn },
    },
    { selector: 'edge.inferred-source', style: { 'source-arrow-shape': 'circle', 'source-arrow-fill': 'hollow' } },
    { selector: 'edge.inferred-target', style: { 'target-arrow-shape': 'circle', 'target-arrow-fill': 'hollow' } },
    { selector: 'edge.group-link', style: { width: 1.5, 'line-color': theme.netflow } },
    // Links between rows: their own path, with a port on each card and a lane
    // in the gap between rows (elements.ts, routeLinks), so no two share a stretch.
    {
      selector: 'edge.routed',
      style: {
        'curve-style': 'segments',
        'edge-distances': 'node-position',
        'segment-weights': 'data(segW)',
        'segment-distances': 'data(segD)',
        'source-endpoint': 'data(srcEnd)',
        'target-endpoint': 'data(tgtEnd)',
      },
    },
    // Links between nodes of the same row: arcs over the row (elements.ts, sameRowArc).
    {
      selector: 'edge.same-row',
      style: { 'curve-style': 'unbundled-bezier', 'control-point-distances': 'data(arc)', 'control-point-weights': 0.5 },
    },
    { selector: '.stale', style: { opacity: 0.45 } },
    { selector: ':selected', style: { 'overlay-color': theme.accent, 'overlay-opacity': 0.2, 'overlay-padding': 6 } },
  ]
}
