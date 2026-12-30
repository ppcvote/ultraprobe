/**
 * Optional Agent Threat Rules adapter.
 * The ATR CLI only reads SKILL.md and MCP JSON, so this adapter loads the
 * installed engine and runs stable rules (lane enforce) on every text file.
 * UltraProbe does not depend on agent-threat-rules at runtime.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { Severity } from '../../types.js'
import type { DiscoveredFile } from '../discover.js'
import type { SupplyFinding, SupplyItem } from '../types.js'
import { TESTED_SCANNERS } from '../versions.js'
import { parseJson, spawnRunner, which, type CommandRunner } from './run.js'

export interface AdapterOutcome {
  status: 'ran' | 'skipped' | 'error'
  note?: string
  version?: string
  findings: SupplyFinding[]
  itemVerdicts: Record<string, 'dangerous' | 'suspicious' | 'clean'>
}

const ENGINE_SCRIPT = `
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const root = process.env.ULTRAPROBE_ATR_ROOT
const manifest = JSON.parse(readFileSync(process.env.ULTRAPROBE_ATR_MANIFEST, 'utf8'))
const { ATREngine } = await import(pathToFileURL(join(root, 'dist/index.js')).href)
const engine = new ATREngine({ lane: 'enforce', rulesDir: join(root, 'rules') })
await engine.loadRules()
const matches = []
for (const file of manifest) {
  for (const match of engine.scanSkill(file.text)) {
    matches.push({
      file: file.path,
      id: match.rule?.id ?? match.ruleId ?? 'ATR',
      severity: match.rule?.severity ?? match.severity ?? 'high',
      title: match.rule?.title ?? match.rule?.id ?? 'ATR finding',
      snippet: String(match.matchedPatterns?.[0] ?? match.rule?.title ?? '').slice(0, 200),
    })
  }
}
process.stdout.write(JSON.stringify({ matches }))
`

function mapSeverity(value: unknown): Severity {
  const s = String(value ?? 'high').toLowerCase()
  if (s === 'critical') return 'critical'
  if (s === 'high') return 'high'
  if (s === 'low' || s === 'informational') return 'low'
  return 'medium'
}

function itemForFile(items: SupplyItem[], file: string): string {
  const order: SupplyItem['kind'][] = ['skill', 'mcp', 'npm', 'pypi', 'file', 'directory']
  for (const kind of order) {
    const hit = items.find(item => item.kind === kind && item.files.includes(file))
    if (hit) return hit.id
  }
  return items[0]?.id ?? 'directory:.'
}

/** Walk up from the atr binary to the agent-threat-rules package root. */
export function atrPackageRoot(atrBin: string): string | null {
  let dir = dirname(realpathSync(atrBin))
  for (let i = 0; i < 6; i++) {
    const pkg = join(dir, 'package.json')
    if (existsSync(pkg)) {
      try {
        const name = JSON.parse(readFileSync(pkg, 'utf8')).name
        if (name === 'agent-threat-rules') return dir
      } catch {
        // keep walking
      }
    }
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return null
}

export function runAtr(
  items: SupplyItem[],
  files: DiscoveredFile[],
  runner: CommandRunner = spawnRunner,
  pathEnv = process.env.PATH ?? '',
): AdapterOutcome {
  const bin = which(TESTED_SCANNERS.atr.command, pathEnv)
  if (!bin) {
    return {
      status: 'skipped',
      note: `atr not found on PATH (tested ${TESTED_SCANNERS.atr.version}). Install agent-threat-rules to add ATR findings.`,
      findings: [],
      itemVerdicts: {},
    }
  }

  let root: string | null = null
  try {
    root = atrPackageRoot(bin)
  } catch {
    root = null
  }
  // Tests put a fake atr on PATH. The mock runner does not need a real package.
  if (!root && runner === spawnRunner) {
    return {
      status: 'error',
      note: 'atr is on PATH but the agent-threat-rules package root could not be found',
      findings: [],
      itemVerdicts: {},
    }
  }

  const scannable = files.filter(f => !f.unscanned && (f.text.length > 0 || f.privateKey))
  const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-atr-'))
  const manifest = join(dir, 'files.json')
  writeFileSync(manifest, JSON.stringify(scannable.map(f => ({ path: f.path, text: f.text }))))

  try {
    const result = runner(process.execPath, ['--input-type=module', '-e', ENGINE_SCRIPT, manifest], {
      ...process.env,
      ULTRAPROBE_ATR_ROOT: root ?? '',
      ULTRAPROBE_ATR_MANIFEST: manifest,
      ATR_LANE: 'enforce',
    })
    if (result.timedOut) return { status: 'error', note: 'atr engine timed out', findings: [], itemVerdicts: {} }
    if (result.code !== 0) {
      return {
        status: 'error',
        note: `atr engine exited ${result.code}: ${result.stderr.trim() || result.stdout.trim() || 'no output'}`,
        findings: [],
        itemVerdicts: {},
      }
    }
    let data: any
    try {
      data = parseJson(result.stdout)
    } catch (err) {
      return {
        status: 'error',
        note: `atr JSON could not be read: ${err instanceof Error ? err.message : String(err)}`,
        findings: [],
        itemVerdicts: {},
      }
    }
    const findings: SupplyFinding[] = []
    const itemVerdicts: Record<string, 'dangerous' | 'suspicious' | 'clean'> = {}
    for (const match of Array.isArray(data?.matches) ? data.matches : []) {
      const file = String(match.file ?? '')
      const itemId = itemForFile(items, file)
      const severity = mapSeverity(match.severity)
      findings.push({
        ruleId: String(match.id ?? 'ATR'),
        severity,
        source: 'atr',
        title: { en: String(match.title ?? match.id ?? 'ATR finding'), zhTW: 'ATR 發現項目' },
        description: {
          en: `Agent Threat Rules ${match.id ?? ''} matched stable rule text.`.trim(),
          zhTW: `Agent Threat Rules ${match.id ?? ''} 的穩定規則相符。`.trim(),
        },
        evidence: { file, line: 1, snippet: String(match.snippet ?? '').slice(0, 200) },
        itemId,
        atrIds: match.id ? [String(match.id)] : undefined,
      })
      const prev = itemVerdicts[itemId]
      const next = severity === 'critical' || severity === 'high' ? 'dangerous' : 'suspicious'
      if (prev !== 'dangerous') itemVerdicts[itemId] = next
    }
    for (const item of items) {
      if (!itemVerdicts[item.id]) itemVerdicts[item.id] = 'clean'
    }
    return {
      status: 'ran',
      version: TESTED_SCANNERS.atr.version,
      note: `ran ATR engine lane enforce on ${scannable.length} text file(s) (tested ${TESTED_SCANNERS.atr.version})`,
      findings,
      itemVerdicts,
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
