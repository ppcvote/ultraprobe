import { readdirSync, realpathSync, rmSync } from 'node:fs'
import { join, relative } from 'node:path'
import { collectExcludes } from '../monitor/exclude.js'
import { discoverMonitorFiles } from '../monitor/discover.js'
import { SEVERITY_RANK } from '../monitor/types.js'
import { previousMonth } from '../report/monthly.js'
import { HARD_FILE_BYTES } from '../supply/discover.js'
import { capture, carryForward, type Scan } from './evidence.js'
import { checkStorage, json, readJson, save, stat, type Client } from './files.js'

export interface Month {
  clientId: string
  root: string
  month: string
  scan?: Scan
  lastSuccess?: Scan
  error?: string
}

function validScan(scan: Scan, c: Client) {
  return scan.kind === 'ultraprobe-monitor' && scan.root === c.root && Array.isArray(scan.notes)
    && Array.isArray(scan.findings) && scan.findings.every(f =>
      f?.fingerprint && Object.hasOwn(SEVERITY_RANK, f.severity) && Array.isArray(f.excerpt)
      && (f.decision === undefined || (['confirmed', 'pending', 'false-positive'].includes(f.decision)
        && typeof f.reason === 'string' && f.reason.trim())))
}

export function readMonth(c: Client, month: string): Month | undefined {
  checkStorage(c)
  const file = join(c.dir, month + '.json')
  if (!stat(file)) return
  const data: Month = readJson(file)
  const scan = data?.scan ?? data?.lastSuccess
  if (data?.clientId !== c.id || data.root !== c.root || data.month !== month
    || (!data.scan && !data.error) || (data.scan && (data.lastSuccess || data.error))
    || (scan && !validScan(scan, c))) {
    throw new Error(`Invalid or mismatched history for ${c.id} in ${month}.`)
  }
  return data
}

export function prior(c: Client, month: string) {
  return readMonth(c, previousMonth(month)!)?.scan
}

export function writeMonth(c: Client, data: Month) {
  checkStorage(c, true)
  const text = json(data)
  // Invalidate the old draft whenever the review or scan changes.
  rmSync(join(c.dir, data.month + '.html'), { force: true })
  save(join(c.dir, data.month + '.json'), text)
}

export async function scanClient(c: Client): Promise<Scan> {
  const { runMonitor } = await import('../monitor/scan.js')
  const { redactExcerpt } = await import('../monitor/redact.js')
  // Monitor reads prompts and manifests in full. Apply the supply hard limit first.
  const settings = join(c.root, '.ultraprobe')
  stat(settings)
  const config = stat(join(settings, 'monitor.json'))
  if (config && (!config.isFile() || config.size > 1024 * 1024)) throw new Error('Expected a monitor config file up to 1 MiB.')
  const groups = discoverMonitorFiles(c.root, collectExcludes(c.root, c.exclude))
  for (const path of new Set(Object.values(groups).flat())) {
    if ((stat(join(c.root, path))?.size ?? 0) > HARD_FILE_BYTES) {
      throw new Error(`Monitor input exceeds ${HARD_FILE_BYTES} bytes: ${path}`)
    }
  }
  const snapshot = await runMonitor({ root: c.root, exclude: c.exclude })
  return capture(snapshot, redactExcerpt)
}

export function message(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}

export async function runMonth(c: Client, month: string, force: boolean, scan: typeof scanClient) {
  const current = readMonth(c, month)
  if (current?.scan && !force) return 'skipped'
  const lastSuccess = current?.scan ?? current?.lastSuccess
  const data: Month = { clientId: c.id, month, root: c.root }
  try {
    if (!stat(c.root)?.isDirectory() || relative(c.root, realpathSync(c.root))) {
      throw new Error('Expected a local project directory without links.')
    }
    readdirSync(c.root)
    data.scan = await scan(c)
    carryForward(data.scan, lastSuccess ?? prior(c, month))
  } catch (error) {
    delete data.scan
    data.lastSuccess = lastSuccess
    data.error = message(error)
    writeMonth(c, data)
    throw error
  }
  writeMonth(c, data)
  return 'scanned'
}
