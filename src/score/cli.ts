/**
 * ultraprobe — `ultraprobe score` command
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { parseArgs } from 'node:util'
import { computeScore } from './formula.js'
import { loadResultFiles } from './load.js'
import { formatScoreJson, formatScoreReport } from './report.js'
import type { ExposureFactors, ScoreLang } from './types.js'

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

function parseLang(value: OptionValue): ScoreLang {
  if (value === undefined || value === 'both') return 'both'
  if (value === 'en' || value === 'en-US') return 'en'
  if (value === 'zh-TW' || value === 'zh' || value === 'zh-Hant') return 'zh-TW'
  throw new Error(`Invalid --lang ${quote(value)}: expected en, zh-TW, or both.`)
}

function parseThreshold(value: OptionValue): number {
  const num = typeof value === 'string' && value.trim() !== '' ? Number(value) : NaN
  if (!(num >= 0 && num <= 100)) {
    throw new Error(`Invalid --threshold ${quote(value)}: expected a number from 0 to 100.`)
  }
  return num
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

export function runScore(argv: string[]): void {
  const options = {
    output: { type: 'string', short: 'o', default: 'table' },
    lang: { type: 'string' },
    threshold: { type: 'string', short: 't', default: '60' },
    exposure: { type: 'string' },
    timestamp: { type: 'string' },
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

  const format = values.output
  if (format !== 'table' && format !== 'json') {
    throw new Error(`Invalid --output ${quote(format)}: expected table or json.`)
  }
  const lang = parseLang(values.lang)
  const threshold = parseThreshold(values.threshold)
  const timestamp = parseTimestamp(values.timestamp)
  const loaded = loadResultFiles(positionals, typeof values.exposure === 'string' ? values.exposure : undefined)
  const declared = { ...loaded.declared, ...declaredFromFlags(values as Record<string, OptionValue>) }
  const report = computeScore(loaded.inputs, { timestamp, declared })

  if (format === 'json') process.stdout.write(formatScoreJson(report) + '\n')
  else process.stdout.write(formatScoreReport(report, lang))

  process.exit(report.score >= threshold ? 0 : 1)
}
