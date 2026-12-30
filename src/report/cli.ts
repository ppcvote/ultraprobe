/**
 * ultraprobe — report CLI (monthly + compliance)
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { parseArgs } from 'node:util'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { buildComplianceReport, detectReportLang, formatComplianceJson, formatComplianceMarkdown } from '../compliance/report.js'
import { buildMonthlyReport, formatMonthlyHtml, formatMonthlyJson, formatMonthlyMarkdown } from './monthly.js'

type OptionValue = string | boolean | undefined

function rejectUnknown(values: Record<string, OptionValue>, known: Record<string, unknown>): void {
  const unknown = Object.keys(values).find(name => !Object.hasOwn(known, name))
  if (unknown) throw new Error(`Unknown option --${unknown}. Run 'ultraprobe help' for usage.`)
}

function writeOut(text: string, out?: string): void {
  if (!out) {
    process.stdout.write(text.endsWith('\n') ? text : text + '\n')
    return
  }
  mkdirSync(dirname(resolve(out)), { recursive: true })
  writeFileSync(out, text.endsWith('\n') ? text : text + '\n')
}

function runMonthly(argv: string[]): void {
  const options = {
    history: { type: 'string', default: '.ultraprobe/history' },
    lang: { type: 'string' },
    format: { type: 'string', default: 'md' },
    out: { type: 'string' },
    period: { type: 'string' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  const lang = detectReportLang(typeof values.lang === 'string' ? values.lang : 'zh')
  const format = String(values.format ?? 'md')
  if (!['md', 'markdown', 'html', 'json'].includes(format)) {
    throw new Error(`Invalid --format "${format}": expected md, html, or json.`)
  }
  const report = buildMonthlyReport(resolve(String(values.history)), lang, typeof values.period === 'string' ? values.period : undefined)
  const text = format === 'html' ? formatMonthlyHtml(report) : format === 'json' ? formatMonthlyJson(report) : formatMonthlyMarkdown(report)
  writeOut(text, typeof values.out === 'string' ? values.out : undefined)
}

function runCompliance(argv: string[]): void {
  const options = {
    from: { type: 'string' },
    lang: { type: 'string' },
    format: { type: 'string', default: 'md' },
    out: { type: 'string' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  const lang = detectReportLang(typeof values.lang === 'string' ? values.lang : 'zh')
  const format = String(values.format ?? 'md')
  if (!['md', 'markdown', 'json'].includes(format)) {
    throw new Error(`Invalid --format "${format}": expected md or json.`)
  }
  const raw = typeof values.from === 'string' ? JSON.parse(readFileSync(values.from, 'utf-8')) as unknown : undefined
  const report = buildComplianceReport(raw, lang)
  writeOut(format === 'json' ? formatComplianceJson(report) : formatComplianceMarkdown(report), typeof values.out === 'string' ? values.out : undefined)
}

export function runReportCli(argv: string[]): void {
  const sub = argv[0]
  if (sub === 'monthly') return runMonthly(argv.slice(1))
  if (sub === 'compliance') return runCompliance(argv.slice(1))
  throw new Error('Usage: ultraprobe report monthly|compliance [options]')
}
