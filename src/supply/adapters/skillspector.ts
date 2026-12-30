/**
 * Optional NVIDIA SkillSpector adapter. LLM is always off (--no-llm).
 * OSV lookups stay local: if the caller did not set SKILLSPECTOR_OSV_DB_PATH,
 * we point it at an empty directory so SkillSpector does not contact OSV.dev.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { mkdtempSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Severity } from '../../types.js'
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

function mapSeverity(value: unknown): Severity {
  const s = String(value ?? 'MEDIUM').toUpperCase()
  if (s === 'CRITICAL') return 'critical'
  if (s === 'HIGH') return 'high'
  if (s === 'LOW') return 'low'
  return 'medium'
}

export function runSkillSpector(
  scanPath: string,
  items: SupplyItem[],
  runner: CommandRunner = spawnRunner,
  pathEnv = process.env.PATH ?? '',
): AdapterOutcome {
  const bin = which(TESTED_SCANNERS.skillspector.command, pathEnv)
  if (!bin) {
    return {
      status: 'skipped',
      note: `skillspector not found on PATH (tested ${TESTED_SCANNERS.skillspector.version}). Install it to add SkillSpector findings.`,
      findings: [],
      itemVerdicts: {},
    }
  }

  const skillItems = items.filter(i => i.kind === 'skill')
  if (skillItems.length === 0) {
    return {
      status: 'skipped',
      note: 'no SKILL.md found, SkillSpector was not run',
      findings: [],
      itemVerdicts: {},
    }
  }

  const offlineDir = process.env.SKILLSPECTOR_OSV_DB_PATH ? null : mkdtempSync(join(tmpdir(), 'ultraprobe-osv-'))
  const env = {
    ...process.env,
    SKILLSPECTOR_OSV_DB_PATH: process.env.SKILLSPECTOR_OSV_DB_PATH ?? offlineDir!,
  }

  const findings: SupplyFinding[] = []
  const itemVerdicts: Record<string, 'dangerous' | 'suspicious' | 'clean'> = {}

  try {
    for (const item of skillItems) {
      const rootIsFile = statSync(scanPath).isFile()
      const target = rootIsFile || item.path === '.' || item.path === 'SKILL.md' ? scanPath : join(scanPath, item.path)
      const result = runner(bin, ['scan', target, '--no-llm', '--format', 'json'], env)
      if (result.timedOut) {
        return { status: 'error', note: 'skillspector timed out', findings, itemVerdicts }
      }
      // Exit 1 means SkillSpector itself judged the skill risky; still parse the report.
      if (result.code !== 0 && result.code !== 1) {
        return {
          status: 'error',
          note: `skillspector exited ${result.code}: ${result.stderr.trim() || result.stdout.trim() || 'no output'}`,
          findings,
          itemVerdicts,
        }
      }
      let data: any
      try {
        data = parseJson(result.stdout)
      } catch (err) {
        return {
          status: 'error',
          note: `skillspector JSON could not be read: ${err instanceof Error ? err.message : String(err)}`,
          findings,
          itemVerdicts,
        }
      }

      const issues = Array.isArray(data?.issues) ? data.issues : []
      for (const issue of issues) {
        const file = String(issue?.location?.file ?? issue?.file ?? 'SKILL.md')
        const line = Number(issue?.location?.start_line ?? issue?.start_line ?? 1) || 1
        const severity = mapSeverity(issue?.severity)
        findings.push({
          ruleId: `skillspector:${issue?.id ?? issue?.rule_id ?? 'finding'}`,
          severity,
          source: 'skillspector',
          title: { en: String(issue?.pattern ?? issue?.category ?? 'SkillSpector finding'), zhTW: 'SkillSpector 發現項目' },
          description: {
            en: String(issue?.explanation ?? issue?.finding ?? issue?.message ?? 'SkillSpector reported a finding.'),
            zhTW: String(issue?.explanation ?? issue?.finding ?? issue?.message ?? 'SkillSpector 回報了一項發現。'),
          },
          evidence: { file, line, snippet: String(issue?.finding ?? issue?.code_snippet ?? issue?.pattern ?? '').slice(0, 200) },
          itemId: item.id,
        })
      }

      const recommendation = String(data?.risk_assessment?.recommendation ?? '')
      const maxSev = String(data?.risk_assessment?.max_issue_severity ?? '')
      if (recommendation === 'DO_NOT_INSTALL' || maxSev === 'CRITICAL' || maxSev === 'HIGH' || result.code === 1) {
        itemVerdicts[item.id] = 'dangerous'
      } else if (issues.length > 0 || recommendation === 'CAUTION') {
        itemVerdicts[item.id] = 'suspicious'
      } else {
        itemVerdicts[item.id] = 'clean'
      }
    }
  } finally {
    if (offlineDir) rmSync(offlineDir, { recursive: true, force: true })
  }

  return {
    status: 'ran',
    version: TESTED_SCANNERS.skillspector.version,
    note: `ran skillspector --no-llm (tested ${TESTED_SCANNERS.skillspector.version})`,
    findings,
    itemVerdicts,
  }
}
