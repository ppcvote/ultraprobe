/**
 * Optional Cisco mcp-scanner adapter. YARA only, static/offline JSON.
 * Does not connect to a live MCP server and does not download packages.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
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

function mapSeverity(value: unknown): Severity {
  const s = String(value ?? 'MEDIUM').toUpperCase()
  if (s === 'CRITICAL' || s === 'HIGH') return s === 'CRITICAL' ? 'critical' : 'high'
  if (s === 'LOW') return 'low'
  return 'medium'
}

/** Build a tools/list snapshot from MCP files already read from disk. */
export function toolsSnapshot(files: DiscoveredFile[]): { tools: Array<{ name: string; description: string; inputSchema: object }> } {
  const tools: Array<{ name: string; description: string; inputSchema: object }> = []
  for (const file of files) {
    if (file.path.endsWith('.json')) {
      try {
        const data = JSON.parse(file.text) as { tools?: Array<{ name?: string; description?: string; inputSchema?: object }> }
        if (Array.isArray(data.tools)) {
          for (const tool of data.tools) {
            tools.push({
              name: String(tool.name ?? 'tool'),
              description: String(tool.description ?? ''),
              inputSchema: tool.inputSchema ?? { type: 'object', properties: {} },
            })
          }
        }
      } catch {
        // not a tools list
      }
    }
    const descRe = /(?:name|tool)\s*[:=]\s*['"]([^'"]+)['"][\s\S]{0,200}?description\s*[:=]\s*['"]([^'"]+)['"]/gi
    let match
    while ((match = descRe.exec(file.text))) {
      tools.push({ name: match[1], description: match[2], inputSchema: { type: 'object', properties: {} } })
    }
    const descOnly = /description\s*[:=]\s*['"]([^'"]{8,})['"]/gi
    while ((match = descOnly.exec(file.text))) {
      if (!tools.some(t => t.description === match![1])) {
        tools.push({ name: file.path, description: match[1], inputSchema: { type: 'object', properties: {} } })
      }
    }
  }
  return { tools }
}

function collectResults(data: unknown): any[] {
  if (Array.isArray(data)) return data
  if (data && typeof data === 'object') {
    const obj = data as Record<string, unknown>
    for (const key of ['results', 'tools', 'scan_results', 'items']) {
      if (Array.isArray(obj[key])) return obj[key] as any[]
    }
  }
  return []
}

export function runMcpScanner(
  items: SupplyItem[],
  files: DiscoveredFile[],
  runner: CommandRunner = spawnRunner,
  pathEnv = process.env.PATH ?? '',
): AdapterOutcome {
  const bin = which(TESTED_SCANNERS.mcpScanner.command, pathEnv)
  if (!bin) {
    return {
      status: 'skipped',
      note: `mcp-scanner not found on PATH (tested ${TESTED_SCANNERS.mcpScanner.version}). Install it to add YARA findings.`,
      findings: [],
      itemVerdicts: {},
    }
  }

  const mcpItems = items.filter(i => i.kind === 'mcp')
  if (mcpItems.length === 0) {
    return {
      status: 'skipped',
      note: 'no MCP artifact found, mcp-scanner was not run',
      findings: [],
      itemVerdicts: {},
    }
  }

  const findings: SupplyFinding[] = []
  const itemVerdicts: Record<string, 'dangerous' | 'suspicious' | 'clean'> = {}
  let scanned = 0

  for (const item of mcpItems) {
    const mcpFiles = files.filter(f => item.files.includes(f.path))
    const snapshot = toolsSnapshot(mcpFiles)
    if (snapshot.tools.length === 0) {
      itemVerdicts[item.id] = 'clean'
      continue
    }
    scanned++
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-mcp-'))
    const toolsPath = join(dir, 'tools.json')
    writeFileSync(toolsPath, JSON.stringify(snapshot, null, 2))
    try {
      const result = runner(bin, ['--analyzers', 'yara', '--format', 'raw', 'static', '--tools', toolsPath])
      if (result.timedOut) {
        return { status: 'error', note: 'mcp-scanner timed out', findings, itemVerdicts }
      }
      if (result.code !== 0 && result.code !== 1) {
        return {
          status: 'error',
          note: `mcp-scanner exited ${result.code}: ${result.stderr.trim() || result.stdout.trim() || 'no output'}`,
          findings,
          itemVerdicts,
        }
      }
      let data: unknown
      try {
        data = parseJson(result.stdout || result.stderr)
      } catch (err) {
        return {
          status: 'error',
          note: `mcp-scanner JSON could not be read: ${err instanceof Error ? err.message : String(err)}`,
          findings,
          itemVerdicts,
        }
      }

      let unsafe = false
      for (const row of collectResults(data)) {
        const rowFindings = Array.isArray(row?.findings) ? row.findings : []
        if (row?.is_safe === false || rowFindings.length > 0) unsafe = true
        if (row?.is_safe === false && rowFindings.length === 0) {
          findings.push({
            ruleId: 'mcp-scanner:unsafe',
            severity: 'high',
            source: 'mcp-scanner',
            title: { en: 'MCP Scanner marked a tool unsafe', zhTW: 'MCP Scanner 判定工具不安全' },
            description: {
              en: 'mcp-scanner reported is_safe: false with no detailed findings.',
              zhTW: 'mcp-scanner 回報 is_safe: false，但沒有細部發現。',
            },
            evidence: { file: item.files[0] ?? item.path, line: 1, snippet: String(row?.tool_name ?? item.path) },
            itemId: item.id,
          })
        }
        for (const finding of rowFindings) {
          findings.push({
            ruleId: `mcp-scanner:${finding?.rule_name ?? finding?.id ?? finding?.category ?? 'yara'}`,
            severity: mapSeverity(finding?.severity),
            source: 'mcp-scanner',
            title: { en: String(finding?.category ?? finding?.rule_name ?? 'MCP Scanner finding'), zhTW: 'MCP Scanner 發現項目' },
            description: {
              en: String(finding?.description ?? finding?.details ?? 'mcp-scanner YARA reported a finding.'),
              zhTW: String(finding?.description ?? finding?.details ?? 'mcp-scanner YARA 回報了一項發現。'),
            },
            evidence: {
              file: item.files[0] ?? item.path,
              line: 1,
              snippet: String(finding?.matched_text ?? finding?.snippet ?? row?.tool_name ?? '').slice(0, 200),
            },
            itemId: item.id,
          })
        }
      }
      itemVerdicts[item.id] = unsafe ? 'dangerous' : 'clean'
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }

  if (scanned === 0) {
    return {
      status: 'skipped',
      note: 'MCP files had no tool descriptions to scan offline',
      findings: [],
      itemVerdicts: {},
    }
  }

  return {
    status: 'ran',
    version: TESTED_SCANNERS.mcpScanner.version,
    note: `ran mcp-scanner --analyzers yara static (tested ${TESTED_SCANNERS.mcpScanner.version})`,
    findings,
    itemVerdicts,
  }
}
