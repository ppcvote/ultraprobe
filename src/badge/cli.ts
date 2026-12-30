/**
 * ultraprobe — `ultraprobe badge` command
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import { computeScore } from '../score/formula.js'
import { loadResultFiles } from '../score/load.js'
import { formatScoreJson } from '../score/report.js'
import type { ExposureFactors } from '../score/types.js'
import { buildAttestation, utcDate } from './attest.js'
import { renderBadgeSvg } from './svg.js'

type OptionValue = string | boolean | undefined

const quote = (value: OptionValue) => typeof value === 'string' ? `"${value}"` : '(no value)'

function rejectUnknown(values: Record<string, OptionValue>, known: Record<string, { type: 'string' | 'boolean'; default?: string }>): void {
  const unknown = Object.keys(values).find(name => !Object.hasOwn(known, name))
  if (unknown) throw new Error(`Unknown option ${unknown.length === 1 ? '-' : '--'}${unknown}. Run 'ultraprobe help' for usage.`)
  for (const [name, value] of Object.entries(values)) {
    const option = known[name]
    if (option.type === 'string' && typeof value !== 'string' && option.default === undefined) {
      throw new Error(`Option --${name} needs a value.`)
    }
    if (option.type === 'boolean' && typeof value !== 'boolean') {
      throw new Error(`Option --${name} does not take a value (got ${quote(value)}).`)
    }
  }
}

function parseTimestamp(value: OptionValue): string {
  if (value === undefined) return new Date().toISOString()
  if (typeof value !== 'string' || Number.isNaN(Date.parse(value))) {
    throw new Error(`Invalid --timestamp ${quote(value)}: expected an ISO-8601 time.`)
  }
  return new Date(value).toISOString()
}

function declaredFromFlags(values: Record<string, OptionValue>): Partial<ExposureFactors> {
  const declared: Partial<ExposureFactors> = {}
  const flag = (name: string, key: keyof ExposureFactors) => {
    if (values[name] === true) declared[key] = true as never
    if (values[`no-${name}`] === true) declared[key] = false as never
    if (values[name] === true && values[`no-${name}`] === true) {
      throw new Error(`Cannot pass both --${name} and --no-${name}.`)
    }
  }
  flag('shell', 'shell')
  flag('network', 'network')
  flag('credentials', 'credentials')
  flag('unpinned', 'unpinnedDependencies')
  flag('guard', 'guard')
  flag('ci-scanning', 'ciScanning')
  if (typeof values['mcp-servers'] === 'string') {
    const n = Number(values['mcp-servers'])
    if (!Number.isInteger(n) || n < 0) throw new Error(`Invalid --mcp-servers ${quote(values['mcp-servers'])}: expected a non-negative integer.`)
    declared.mcpServers = n
  }
  return declared
}

export function runBadge(argv: string[]): void {
  const options = {
    exposure: { type: 'string' },
    timestamp: { type: 'string' },
    date: { type: 'string' },
    'out-dir': { type: 'string', default: '.' },
    stdout: { type: 'boolean' },
    shell: { type: 'boolean' },
    'no-shell': { type: 'boolean' },
    network: { type: 'boolean' },
    'no-network': { type: 'boolean' },
    credentials: { type: 'boolean' },
    'no-credentials': { type: 'boolean' },
    unpinned: { type: 'boolean' },
    'no-unpinned': { type: 'boolean' },
    guard: { type: 'boolean' },
    'no-guard': { type: 'boolean' },
    'ci-scanning': { type: 'boolean' },
    'no-ci-scanning': { type: 'boolean' },
    'mcp-servers': { type: 'string' },
  } as const
  const { values, positionals } = parseArgs({ args: argv, options, allowPositionals: true, strict: false })
  rejectUnknown(values as Record<string, OptionValue>, options)

  const timestamp = parseTimestamp(values.timestamp)
  const date = typeof values.date === 'string' ? values.date : utcDate(timestamp)
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    throw new Error(`Invalid --date ${quote(values.date)}: expected YYYY-MM-DD.`)
  }

  const loaded = loadResultFiles(positionals, typeof values.exposure === 'string' ? values.exposure : undefined)
  const declared = { ...loaded.declared, ...declaredFromFlags(values as Record<string, OptionValue>) }
  const report = computeScore(loaded.inputs, { timestamp, declared })
  const scoreJson = formatScoreJson(report)
  const svg = renderBadgeSvg({ grade: report.grade, date })
  const attestation = buildAttestation(report, loaded.fileHashes, scoreJson, date)
  const attestationJson = JSON.stringify(attestation, null, 2) + '\n'

  if (values.stdout === true) {
    process.stdout.write(svg)
    return
  }

  const outDir = typeof values['out-dir'] === 'string' ? values['out-dir'] : '.'
  mkdirSync(outDir, { recursive: true })
  const svgPath = join(outDir, 'ultraprobe-badge.svg')
  const attPath = join(outDir, 'ultraprobe-attestation.json')
  writeFileSync(svgPath, svg)
  writeFileSync(attPath, attestationJson)
  process.stdout.write(`Wrote ${svgPath}\nWrote ${attPath}\n`)
}
