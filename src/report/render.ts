/**
 * Re-render saved scan or supply JSON without scanning again.
 * Exit codes match `ultraprobe scan` and `ultraprobe supply`.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { formatJson } from '../output/json.js'
import { formatSarif } from '../output/sarif.js'
import { formatTable } from '../output/table.js'
import { adapterFailed, supplyGateFailed } from '../supply/scan.js'
import { detectLang, formatSupplyJson, formatSupplySarif, formatSupplyTable } from '../supply/report.js'
import { depsScanFailed, type DepsSupplyReport } from '../supply/deps-scan.js'
import { mcpConfigGateFailed, type McpConfigAuditReport } from '../supply/mcp-config-audit.js'
import { formatMcpConfigJson, formatMcpConfigSarif, formatMcpConfigTable } from '../supply/mcp-config-report.js'
import type { SupplyReport } from '../supply/types.js'
import type { ScanReport, OutputFormat, Severity } from '../types.js'

const FAIL_ON: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'note']

export function parseRenderFormat(value: string | undefined): OutputFormat {
  const format = value ?? 'table'
  if (format === 'table' || format === 'json' || format === 'sarif') return format
  throw new Error(`Invalid --output "${format}": expected table, json, or sarif.`)
}

export function parseRenderFailOn(value: string | undefined): Severity {
  const found = FAIL_ON.find(level => level === (value ?? 'high'))
  if (!found) throw new Error(`Invalid --fail-on "${value}": expected one of ${FAIL_ON.join(', ')}.`)
  return found
}

export function parseRenderThreshold(value: string | undefined): number {
  const raw = value ?? '60'
  const num = raw.trim() !== '' ? Number(raw) : NaN
  if (!(num >= 0 && num <= 100)) {
    throw new Error(`Invalid --threshold "${raw}": expected a number from 0 to 100.`)
  }
  return num
}

export function asScanReport(raw: unknown): ScanReport {
  if (!raw || typeof raw !== 'object') throw new Error('Scan JSON is not an object.')
  const report = raw as ScanReport
  if (typeof report.score !== 'number' || typeof report.grade !== 'string' || !report.defense || !report.pii) {
    throw new Error('Scan JSON is missing score, grade, defense, or pii.')
  }
  return report
}

export function asSupplyReport(raw: unknown): SupplyReport {
  if (!raw || typeof raw !== 'object') throw new Error('Supply JSON is not an object.')
  const report = raw as SupplyReport
  if (!Array.isArray(report.findings) || !Array.isArray(report.verdicts) || !report.summary) {
    throw new Error('Supply JSON is missing findings, verdicts, or summary.')
  }
  return report
}

export function isMcpConfigReport(raw: unknown): raw is McpConfigAuditReport {
  if (!raw || typeof raw !== 'object') return false
  const report = raw as McpConfigAuditReport
  return report.input?.mode === 'mcp-config'
    && Array.isArray(report.findings)
    && Array.isArray(report.configs)
    && Array.isArray(report.servers)
    && !!report.summary
    && typeof report.summary === 'object'
}

export function asMcpConfigReport(raw: unknown): McpConfigAuditReport {
  if (!isMcpConfigReport(raw)) throw new Error('MCP config JSON is missing configs, servers, findings, or summary.')
  return raw
}

export function renderScanReport(report: ScanReport, format: OutputFormat, threshold: number): { text: string; exitCode: number } {
  const remainingOpen = report.defense.undefended.some(id => report.defense.checks.find(check => check.id === id)?.baselined !== true)
    || report.pii.matches.some(match => match.baselined !== true)
  const judged = { ...report, pass: report.baseline && !remainingOpen ? true : report.score >= threshold }
  const text = format === 'json' ? formatJson(judged) : format === 'sarif' ? formatSarif(judged) : formatTable(judged, threshold)
  return { text, exitCode: judged.pass ? 0 : 1 }
}

export function renderSupplyReport(
  report: SupplyReport,
  format: OutputFormat,
  lang: ReturnType<typeof detectLang>,
  failOn: Severity,
  failOnAdapterError = false,
): { text: string; exitCode: number } {
  const text = format === 'json' ? formatSupplyJson(report) : format === 'sarif' ? formatSupplySarif(report) : formatSupplyTable(report, lang)
  if (failOnAdapterError && adapterFailed(report)) return { text, exitCode: 2 }
  if (supplyGateFailed(report, failOn)) return { text, exitCode: 1 }
  if (report.deps && depsScanFailed(report as DepsSupplyReport)) return { text, exitCode: 2 }
  return { text, exitCode: 0 }
}

export function renderMcpConfigReport(
  report: McpConfigAuditReport,
  format: OutputFormat,
  lang: ReturnType<typeof detectLang>,
  failOn: Severity,
): { text: string; exitCode: number } {
  const text = format === 'json' ? formatMcpConfigJson(report) : format === 'sarif' ? formatMcpConfigSarif(report) : formatMcpConfigTable(report, lang)
  return { text, exitCode: mcpConfigGateFailed(report, failOn) ? 1 : 0 }
}
