/**
 * ultraprobe — self-contained shields-style SVG badge (no network, no external fonts required)
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { Grade } from '../types.js'

const GRADE_COLOR: Record<Grade, string> = {
  A: '#4c1',
  B: '#97ca00',
  C: '#dfb317',
  D: '#fe7d37',
  E: '#e05d44',
  F: '#e05d44',
}

function escapeXml(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;')
}

/** Approximate Verdana 11px width used by shields.io-style badges. */
function textWidth(text: string): number {
  let width = 0
  for (const ch of text) {
    if (ch === ' ') width += 4
    else if (/[A-Z]/.test(ch)) width += 8
    else if (/[0-9-]/.test(ch)) width += 7
    else width += 7
  }
  return width
}

export interface BadgeSvgOptions {
  grade: Grade
  date: string
  label?: string
}

/** Render a shields-style badge showing grade and date. The SVG has no external references. */
export function renderBadgeSvg(options: BadgeSvgOptions): string {
  const label = options.label ?? 'ultraprobe'
  const message = `${options.grade} ${options.date}`
  const leftPad = 10
  const rightPad = 10
  const leftWidth = textWidth(label) + leftPad * 2
  const rightWidth = textWidth(message) + rightPad * 2
  const width = leftWidth + rightWidth
  const height = 20
  const color = GRADE_COLOR[options.grade]
  const labelEsc = escapeXml(label)
  const messageEsc = escapeXml(message)

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" role="img" aria-label="${labelEsc}: ${messageEsc}">`,
    `<title>${labelEsc}: ${messageEsc}</title>`,
    `<linearGradient id="s" x2="0" y2="100%">`,
    `<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>`,
    `<stop offset="1" stop-opacity=".1"/>`,
    `</linearGradient>`,
    `<clipPath id="r"><rect width="${width}" height="${height}" rx="3" fill="#fff"/></clipPath>`,
    `<g clip-path="url(#r)">`,
    `<rect width="${leftWidth}" height="${height}" fill="#555"/>`,
    `<rect x="${leftWidth}" width="${rightWidth}" height="${height}" fill="${color}"/>`,
    `<rect width="${width}" height="${height}" fill="url(#s)"/>`,
    `</g>`,
    `<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">`,
    `<text x="${leftWidth / 2}" y="14">${labelEsc}</text>`,
    `<text x="${leftWidth + rightWidth / 2}" y="14">${messageEsc}</text>`,
    `</g>`,
    `</svg>`,
    ``,
  ].join('')
}

export function badgeHasNetworkReference(svg: string): boolean {
  const withoutNs = svg.replace(/\sxmlns="http:\/\/www\.w3\.org\/2000\/svg"/g, '')
  return /https?:\/\//i.test(withoutNs) || /xlink:href/i.test(withoutNs) || /<image[\s>]/i.test(withoutNs)
}
