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
import { buildOwnerReport } from './owner.js'
import { formatOwnerHtml, formatOwnerMarkdown, loadLogo } from './owner-format.js'
import { detectActionSummaryLang, formatActionSummaryMarkdown, parseActionSummaryInput } from './action-summary.js'
import { upsertActionComment } from './action-comment.js'
import { detectLang } from '../supply/report.js'
import {
  asMcpConfigReport,
  asScanReport,
  asSupplyReport,
  isMcpConfigReport,
  parseRenderFailOn,
  parseRenderFormat,
  parseRenderThreshold,
  renderMcpConfigReport,
  renderScanReport,
  renderSupplyReport,
} from './render.js'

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
    audience: { type: 'string' },
    outage: { type: 'string' },
    'brand-name': { type: 'string' },
    'brand-logo': { type: 'string' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  const lang = detectReportLang(typeof values.lang === 'string' ? values.lang : 'zh')
  const format = String(values.format ?? 'md')
  if (!['md', 'markdown', 'html', 'json'].includes(format)) {
    throw new Error(`Invalid --format "${format}": expected md, html, or json.`)
  }
  if (values.audience !== undefined && values.audience !== 'owner') {
    throw new Error('Invalid --audience. Use --audience owner or omit it for the standard report.')
  }
  const history = resolve(String(values.history))
  const period = typeof values.period === 'string' ? values.period : undefined
  if (values.audience === 'owner') {
    if (format === 'json') throw new Error('--audience owner supports md and html only.')
    for (const key of ['brand-name', 'brand-logo', 'period', 'outage'] as const) {
      const value = values[key]
      if (value !== undefined && (typeof value !== 'string' || !value.trim() || value.startsWith('--'))) {
        throw new Error(`Expected a value for --${key}.`)
      }
    }
    const outage = values.outage ? JSON.parse(readFileSync(String(values.outage), 'utf8').replace(/^\uFEFF/, '')) : undefined
    const report = buildOwnerReport(history, lang, period, outage)
    const name = String(values['brand-name'] ?? 'UltraProbe').trim()
    const logo = values['brand-logo'] ? loadLogo(String(values['brand-logo'])) : undefined
    const render = format === 'html' ? formatOwnerHtml : formatOwnerMarkdown
    return writeOut(render(report, name, logo), typeof values.out === 'string' ? values.out : undefined)
  }
  if (values.outage !== undefined) throw new Error('--outage requires --audience owner.')
  if (values['brand-name'] !== undefined || values['brand-logo'] !== undefined) {
    throw new Error('Brand options require --audience owner.')
  }
  const report = buildMonthlyReport(history, lang, period)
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

function runActionSummary(argv: string[]): void {
  const options = {
    from: { type: 'string' },
    lang: { type: 'string' },
    format: { type: 'string', default: 'markdown' },
    out: { type: 'string' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  if (typeof values.from !== 'string' || !values.from) {
    throw new Error('Usage: ultraprobe report action --from <payload.json> [--lang en|zh-TW] [--format markdown] [--out file]')
  }
  const format = String(values.format ?? 'markdown')
  if (!['md', 'markdown'].includes(format)) {
    throw new Error(`Invalid --format "${format}": expected markdown.`)
  }
  if (values.lang !== undefined && !['en', 'en-US', 'zh', 'zh-TW', 'zh-Hant'].includes(String(values.lang))) {
    throw new Error(`Invalid --lang "${String(values.lang)}": expected en or zh-TW.`)
  }
  const lang = detectActionSummaryLang(typeof values.lang === 'string' ? values.lang : 'en')
  const raw = JSON.parse(readFileSync(values.from, 'utf-8').replace(/^\uFEFF/, '')) as unknown
  writeOut(formatActionSummaryMarkdown(parseActionSummaryInput(raw), lang), typeof values.out === 'string' ? values.out : undefined)
}

export async function runActionCommentCli(argv: string[]): Promise<void> {
  const options = {
    body: { type: 'string' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  if (typeof values.body !== 'string' || !values.body) {
    throw new Error('Usage: ultraprobe report action-comment --body <summary.md>')
  }
  const body = readFileSync(values.body, 'utf-8')
  const result = await upsertActionComment({ body })
  if (result.action === 'skipped' && result.reason && result.reason !== 'pr-comment is off') {
    process.stderr.write(`UltraProbe Action: ${result.reason}.\n`)
  } else if (result.action !== 'skipped') {
    process.stdout.write(`UltraProbe Action: sticky comment ${result.action}.\n`)
  }
}

function readJsonFile(path: string): unknown {
  return JSON.parse(readFileSync(path, 'utf-8').replace(/^\uFEFF/, '')) as unknown
}

function runScanRender(argv: string[]): void {
  const options = {
    from: { type: 'string' },
    output: { type: 'string', short: 'o', default: 'table' },
    threshold: { type: 'string', short: 't', default: '60' },
    out: { type: 'string' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  if (typeof values.from !== 'string' || !values.from) {
    throw new Error('Usage: ultraprobe report scan --from <scan.json> [-o table|json|sarif] [--threshold n] [--out file]')
  }
  const rendered = renderScanReport(
    asScanReport(readJsonFile(values.from)),
    parseRenderFormat(typeof values.output === 'string' ? values.output : 'table'),
    parseRenderThreshold(typeof values.threshold === 'string' ? values.threshold : '60'),
  )
  writeOut(rendered.text, typeof values.out === 'string' ? values.out : undefined)
  process.exit(rendered.exitCode)
}

function runSupplyRender(argv: string[]): void {
  const options = {
    from: { type: 'string' },
    output: { type: 'string', short: 'o', default: 'table' },
    lang: { type: 'string' },
    'fail-on': { type: 'string', default: 'high' },
    'fail-on-adapter-error': { type: 'boolean' },
    out: { type: 'string' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  if (typeof values.from !== 'string' || !values.from) {
    throw new Error('Usage: ultraprobe report supply --from <supply.json> [-o table|json|sarif] [--lang en|zh-TW] [--fail-on severity] [--out file]')
  }
  if (values.lang !== undefined && !['en', 'en-US', 'zh', 'zh-TW', 'zh-Hant'].includes(String(values.lang))) {
    throw new Error(`Invalid --lang "${String(values.lang)}": expected en or zh-TW.`)
  }
  const raw = readJsonFile(values.from)
  const format = parseRenderFormat(typeof values.output === 'string' ? values.output : 'table')
  const lang = detectLang(typeof values.lang === 'string' ? values.lang : 'en')
  const failOn = parseRenderFailOn(typeof values['fail-on'] === 'string' ? values['fail-on'] : 'high')
  const rendered = isMcpConfigReport(raw)
    ? renderMcpConfigReport(asMcpConfigReport(raw), format, lang, failOn)
    : renderSupplyReport(
      asSupplyReport(raw),
      format,
      lang,
      failOn,
      values['fail-on-adapter-error'] === true,
    )
  writeOut(rendered.text, typeof values.out === 'string' ? values.out : undefined)
  process.exit(rendered.exitCode)
}

export function runReportCli(argv: string[]): void {
  const sub = argv[0]
  if (sub === 'monthly') return runMonthly(argv.slice(1))
  if (sub === 'compliance') return runCompliance(argv.slice(1))
  if (sub === 'action') return runActionSummary(argv.slice(1))
  if (sub === 'scan') return runScanRender(argv.slice(1))
  if (sub === 'supply') return runSupplyRender(argv.slice(1))
  throw new Error('Usage: ultraprobe report monthly|compliance|action|scan|supply [options]')
}
