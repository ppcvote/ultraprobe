import { createHash } from 'node:crypto'
import { readFileSync, realpathSync } from 'node:fs'
import { basename, join } from 'node:path'
import { SEVERITY_RANK, type MonitorSnapshot, type NormalizedFinding } from '../monitor/types.js'
import { HARD_FILE_BYTES } from '../supply/discover.js'
import { inside, stat } from './files.js'

export type Decision = 'confirmed' | 'pending' | 'false-positive'
export interface Issue extends NormalizedFinding {
  excerpt: string[]
  digest: string | null
  decision?: Decision
  reason?: string
}

export type Scan = Omit<MonitorSnapshot, 'findings'> & { findings: Issue[] }

function hash(value: string) {
  return createHash('sha256').update(value).digest('hex')
}

/** Capture evidence during the scan. Never open paths supplied by a review import. */
export function capture(snapshot: MonitorSnapshot, redact: (line: string) => string): Scan {
  const groups = new Map<string, NormalizedFinding[]>()
  for (const f of snapshot.findings) {
    const path = f.path?.replace(/\\/g, '/').replace(/^\.\//, '')
    if (!path || /(^|\/)\.\.(\/|$)|^\/|:/.test(path)) throw new Error('Unexpected scan path.')
    if (!groups.has(path)) groups.set(path, [])
    groups.get(path)!.push(f)
  }
  const unique = new Map<string, Issue>()
  for (const [path, findings] of groups) {
    const file = join(snapshot.root, path)
    const info = stat(file)
    if (!info?.isFile() || !inside(snapshot.root, realpathSync(file))) throw new Error(`Cannot read evidence for ${path}.`)
    const hidden = /^(?:\.env(?:\.|$)|id_(?:rsa|ed25519|ecdsa|dsa)$)/i.test(basename(path))
    const raw = info.size <= HARD_FILE_BYTES && !hidden ? readFileSync(file, 'utf8') : undefined
    const text = raw?.replace(/\r\n/g, '\n')
    const lines = text?.split('\n')
    const full = text === undefined ? null : hash(text)
    let cursor = 0
    let piiLine = 1
    const excerpts = new Map<number, string[]>()
    for (const f of findings) {
      let line = f.line
      // PII offsets refer to the original UTF-16 text, except for extracted MCP descriptions.
      if (!line && raw && f.source === 'scan' && f.id.startsWith('pii-') && !/(?:mcp.*|claude_desktop_config)\.json$/i.test(path)) {
        const offset = Number(f.fingerprint.split('|').at(-1))
        if (Number.isInteger(offset) && offset >= 0 && offset < raw.length) {
          if (offset < cursor) { cursor = 0; piiLine = 1 }
          while (cursor < offset) if (raw[cursor++] === '\n') piiLine++
          line = piiLine
        }
      }
      const hit = line && lines ? lines[line - 1] : undefined
      let excerpt = excerpts.get(line ?? 0)
      if (!excerpt) {
        const context = lines?.slice(Math.max(0, (line ?? 1) - 2), (line ?? 2) + 1)
        excerpt = context?.map(s => redact(s.slice(0, 2000))) ?? ['[source withheld]']
        excerpts.set(line ?? 0, excerpt)
      }
      // Ignore location shifts. File-wide checks depend on more than the displayed lines.
      const lineHash = hit === undefined ? undefined : hash(hit)
      const fingerprint = hash(JSON.stringify([f.source, f.id, path, lineHash]))
      const digest = f.id.startsWith('supply-file-') ? full : lineHash ?? full
      const prev = unique.get(fingerprint)
      if (!prev || SEVERITY_RANK[prev.severity] < SEVERITY_RANK[f.severity]) {
        unique.set(fingerprint, { ...f, path, line, fingerprint, digest, excerpt })
      }
    }
  }
  return { ...snapshot, findings: [...unique.values()] }
}

export function carryForward(scan: Scan, previous?: Scan) {
  const before = new Map(previous?.findings.map(f => [f.fingerprint, f]))
  for (const f of scan.findings) {
    const old = before.get(f.fingerprint)
    if (old?.decision && f.digest && old.digest === f.digest && SEVERITY_RANK[f.severity] <= SEVERITY_RANK[old.severity]) {
      f.decision = old.decision
      f.reason = old.reason
    }
  }
}

export function pending(f: Issue) {
  return f.severity !== 'note' && (!f.decision || f.decision === 'pending')
}

export function active(scan: Scan): MonitorSnapshot {
  return { ...scan, findings: scan.findings.filter(f => f.decision !== 'false-positive') }
}
