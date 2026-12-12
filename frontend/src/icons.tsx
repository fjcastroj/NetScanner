/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// Project-owned icons (refresh-ui-style D5), drawn for NetScanner on a
// 24-unit grid with round 2-unit strokes in the current colour. One drawing
// gives both the React icon, always hidden from assistive technologies
// because the text beside it is the accessible name, and the data URI that
// the topology map uses for node icons.
type Shape =
  | { kind: 'path'; d: string }
  | { kind: 'circle'; cx: number; cy: number; r: number; dashed?: boolean }
  | { kind: 'rect'; x: number; y: number; width: number; height: number; rx: number }

const DRAWINGS = {
  // Status marks (D4)
  ok: [
    { kind: 'circle', cx: 12, cy: 12, r: 9 },
    { kind: 'path', d: 'M8 12.5l2.7 2.7L16 9.8' },
  ],
  warning: [
    { kind: 'path', d: 'M12 3.5L2.8 19.5h18.4z' },
    { kind: 'path', d: 'M12 9.5v4.5' },
    { kind: 'path', d: 'M12 17v.01' },
  ],
  error: [
    { kind: 'circle', cx: 12, cy: 12, r: 9 },
    { kind: 'path', d: 'M9 9l6 6M15 9l-6 6' },
  ],
  nodata: [{ kind: 'circle', cx: 12, cy: 12, r: 9, dashed: true }],
} as const satisfies Record<string, readonly Shape[]>

export type IconName = keyof typeof DRAWINGS
export const ICON_NAMES = Object.keys(DRAWINGS) as IconName[]

const DASH = '3 3.2'

function ShapeElement({ shape }: { shape: Shape }) {
  switch (shape.kind) {
    case 'path':
      return <path d={shape.d} />
    case 'circle':
      return <circle cx={shape.cx} cy={shape.cy} r={shape.r} strokeDasharray={shape.dashed ? DASH : undefined} />
    case 'rect':
      return <rect x={shape.x} y={shape.y} width={shape.width} height={shape.height} rx={shape.rx} />
  }
}

export function Icon({ name, className }: { name: IconName; className?: string }) {
  return (
    <svg
      className={className ? `icon ${className}` : 'icon'}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {(DRAWINGS[name] as readonly Shape[]).map((shape, i) => (
        <ShapeElement key={i} shape={shape} />
      ))}
    </svg>
  )
}

function shapeMarkup(shape: Shape): string {
  switch (shape.kind) {
    case 'path':
      return `<path d="${shape.d}"/>`
    case 'circle':
      return `<circle cx="${shape.cx}" cy="${shape.cy}" r="${shape.r}"${shape.dashed ? ` stroke-dasharray="${DASH}"` : ''}/>`
    case 'rect':
      return `<rect x="${shape.x}" y="${shape.y}" width="${shape.width}" height="${shape.height}" rx="${shape.rx}"/>`
  }
}

// An SVG image of the icon in `color` (a hex value read from a theme token),
// for places that take an image URL, such as Cytoscape node backgrounds.
export function iconDataUri(name: IconName, color: string): string {
  if (!/^#[0-9a-fA-F]{3,8}$/.test(color)) throw new Error('icon colour must be a hex value')
  const body = (DRAWINGS[name] as readonly Shape[]).map(shapeMarkup).join('')
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="${color}" ` +
    `stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`
  return `data:image/svg+xml,${encodeURIComponent(svg)}`
}
