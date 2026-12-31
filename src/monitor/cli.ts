/**
 * ultraprobe — monitor CLI
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { parseArgs } from 'node:util'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { diffFindings, diffReports } from './diff.js'
import { ingestReport, parseJsonFile } from './ingest.js'
import { formatIssueBody, upsertMonitorIssue } from './issue.js'
import { runMonitor } from './scan.js'
import { initMonitorWorkflow, MONITOR_INIT_NOTE } from './workflow.js'
import type { MonitorSnapshot } from './types.js'

type OptionValue = string | boolean | string[] | undefined

function rejectUnknown(values: Record<string, OptionValue>, known: Record<string, unknown>): void {
  const unknown = Object.keys(values).find(name => !Object.hasOwn(known, name))
  if (unknown) throw new Error(`Unknown option --${unknown}. Run 'ultraprobe help' for usage.`)
}

function readJson(path: string): unknown {
  return parseJsonFile(readFileSync(path, 'utf-8'))
}

function asSnapshot(raw: unknown): MonitorSnapshot {
  if (raw && typeof raw === 'object' && (raw as MonitorSnapshot).kind === 'ultraprobe-monitor') {
    return raw as MonitorSnapshot
  }
  return {
    kind: 'ultraprobe-monitor',
    version: '',
    timestamp: new Date().toISOString(),
    root: '',
    findings: ingestReport(raw),
    dependencies: [],
    notes: [],
  }
}

async function runInit(argv: string[]): Promise<void> {
  const options = {
    dir: { type: 'string', default: '.' },
    force: { type: 'boolean' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  const dest = initMonitorWorkflow(resolve(String(values.dir ?? '.')), values.force === true)
  process.stdout.write(`Wrote ${dest}\n${MONITOR_INIT_NOTE}\n`)
}

async function runScan(argv: string[]): Promise<void> {
  const options = {
    root: { type: 'string', default: '.' },
    baseline: { type: 'string' },
    out: { type: 'string' },
    from: { type: 'string', multiple: true },
    online: { type: 'boolean' },
    atr: { type: 'boolean' },
    history: { type: 'string' },
    exclude: { type: 'string', multiple: true },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)

  const fromPaths = (Array.isArray(values.from) ? values.from : values.from ? [values.from] : [])
    .filter((path): path is string => typeof path === 'string')
  const from = fromPaths.map(readJson)
  const exclude = (Array.isArray(values.exclude) ? values.exclude : values.exclude ? [values.exclude] : [])
    .filter((path): path is string => typeof path === 'string')
  const root = resolve(String(values.root ?? '.'))
  if (typeof values.baseline === 'string' && values.baseline) {
    const baselineRel = relative(root, resolve(values.baseline)).replace(/\\/g, '/')
    if (baselineRel && !baselineRel.startsWith('../') && baselineRel !== '..') exclude.push(baselineRel)
  }
  const snapshot = await runMonitor({
    root,
    from,
    online: values.online === true,
    atr: values.atr === true,
    exclude,
  })

  const out = typeof values.out === 'string' ? values.out : undefined
  if (out) {
    mkdirSync(dirname(resolve(out)), { recursive: true })
    writeFileSync(out, JSON.stringify(snapshot, null, 2) + '\n')
  } else {
    process.stdout.write(JSON.stringify(snapshot, null, 2) + '\n')
  }

  if (typeof values.history === 'string') {
    mkdirSync(values.history, { recursive: true })
    const stamp = snapshot.timestamp.replace(/[:.]/g, '-')
    writeFileSync(join(values.history, `${stamp}.json`), JSON.stringify(snapshot, null, 2) + '\n')
  }

  if (typeof values.baseline === 'string' && values.baseline) {
    const diff = diffFindings(asSnapshot(readJson(values.baseline)).findings, snapshot.findings)
    process.stderr.write(`New findings: ${diff.added.length}; resolved: ${diff.resolved.length}\n`)
    process.exit(diff.added.length > 0 ? 1 : 0)
  }
  process.exit(0)
}

function runDiff(argv: string[]): void {
  const options = {
    baseline: { type: 'string' },
    current: { type: 'string' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  if (typeof values.baseline !== 'string' || typeof values.current !== 'string') {
    throw new Error('Usage: ultraprobe monitor diff --baseline <file> --current <file>')
  }
  const diff = diffReports(readJson(values.baseline), readJson(values.current))
  process.stdout.write(JSON.stringify(diff, null, 2) + '\n')
  process.exit(diff.added.length > 0 ? 1 : 0)
}

async function runIssue(argv: string[]): Promise<void> {
  const options = {
    current: { type: 'string' },
    baseline: { type: 'string' },
    repo: { type: 'string' },
    post: { type: 'boolean' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  if (typeof values.current !== 'string') throw new Error('Usage: ultraprobe monitor issue --current <file>')
  const current = asSnapshot(readJson(values.current))
  const previous = typeof values.baseline === 'string' && values.baseline
    ? asSnapshot(readJson(values.baseline)).findings
    : []
  const diff = diffFindings(previous, current.findings)
  if (values.post === true) {
    const repo = typeof values.repo === 'string' ? values.repo : process.env.GITHUB_REPOSITORY
    const token = process.env.GITHUB_TOKEN
    if (!repo) throw new Error('Pass --repo owner/name or set GITHUB_REPOSITORY')
    if (!token) throw new Error('GITHUB_TOKEN is required to post an issue')
    const result = await upsertMonitorIssue({ repo, token, snapshot: current, diff })
    process.stdout.write(JSON.stringify(result) + '\n')
    process.exit(0)
  }
  process.stdout.write(formatIssueBody(current, diff) + '\n')
}

export async function runMonitorCli(argv: string[]): Promise<void> {
  const sub = argv[0]
  if (sub === 'init') return runInit(argv.slice(1))
  if (sub === 'diff') {
    runDiff(argv.slice(1))
    return
  }
  if (sub === 'issue') return runIssue(argv.slice(1))
  if (sub === 'run') return runScan(argv.slice(1))
  if (sub === undefined || sub.startsWith('-')) return runScan(argv)
  throw new Error(`Unknown monitor command: ${sub}. Use init, run, diff, or issue.`)
}
