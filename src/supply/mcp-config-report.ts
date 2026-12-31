/**
 * ultraprobe — MCP config audit formatters
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { bold, dim, green, red, yellow } from '../output/ansi.js'
import type { SupplyLang } from './report.js'
import type { McpConfigAuditReport } from './mcp-config-audit.js'
import type { SupplyFinding } from './types.js'

function titleOf(finding: SupplyFinding, lang: SupplyLang): string {
  return lang === 'zh-TW' ? finding.title.zhTW : finding.title.en
}

function descOf(finding: SupplyFinding, lang: SupplyLang): string {
  return lang === 'zh-TW' ? finding.description.zhTW : finding.description.en
}

export function formatMcpConfigJson(report: McpConfigAuditReport): string {
  return JSON.stringify(report, null, 2)
}

export function formatMcpConfigTable(report: McpConfigAuditReport, lang: SupplyLang): string {
  const zh = lang === 'zh-TW'
  const lines: string[] = []
  lines.push('')
  lines.push(bold(zh ? 'UltraProbe MCP 設定稽核' : 'UltraProbe MCP config audit'))
  lines.push(dim(`${zh ? '輸入' : 'Input'}: ${report.input.path}`))
  lines.push(dim(`${zh ? '設定檔' : 'Configs'}: ${report.summary.configs}  ${zh ? '伺服器' : 'Servers'}: ${report.summary.servers}`))
  lines.push(dim(
    `${zh ? '已掃描' : 'Scanned'}: ${report.summary.scanned}  ${zh ? '略過' : 'Skipped'}: ${report.summary.skipped}  ${zh ? '失敗' : 'Failed'}: ${report.summary.failed}`,
  ))
  if (report.summary.baselined) {
    lines.push(dim(`${zh ? '已列入基準' : 'Baselined'}: ${report.summary.baselined}`))
  }
  lines.push('')

  for (const config of report.configs) {
    if (config.error) {
      lines.push(yellow(`${config.label}: ${config.error}`))
    }
  }

  for (const server of report.servers) {
    const paint = server.status === 'failed' ? red : server.status === 'skipped' ? yellow : green
    const target = server.spec ?? server.path ?? ''
    lines.push(`${paint(server.status.toUpperCase().padEnd(8))} ${server.name}  ${server.file}`)
    if (target) lines.push(dim(`         ${target}`))
    if (server.reason) lines.push(dim(`         ${server.reason}`))
    const mine = report.findings.filter(f => f.itemId === `mcp-server:${server.file}:${server.name}`)
    for (const finding of mine) {
      const mark = finding.baselined ? (zh ? '  [已列入基準]' : '  [baselined]') : ''
      lines.push(`  ${finding.severity.padEnd(8)} ${finding.ruleId}  ${titleOf(finding, lang)}${mark}`)
      lines.push(`           ${finding.evidence.file}:${finding.evidence.line}  ${finding.evidence.snippet}`)
      lines.push(dim(`           ${descOf(finding, lang)}`))
    }
    lines.push('')
  }

  if (report.summary.capped) {
    lines.push(yellow(zh ? '已達伺服器上限，其餘項目略過。' : 'Server cap reached; remaining entries were skipped.'))
  }

  const dangerous = report.summary.dangerous
  lines.push(dangerous > 0
    ? red(zh ? `結果：危險（${dangerous} 個項目）` : `Result: DANGEROUS (${dangerous} item(s))`)
    : green(zh ? '結果：未標為危險' : 'Result: no item flagged dangerous'))
  lines.push(dim(zh
    ? `摘要：已掃描 ${report.summary.scanned}、略過 ${report.summary.skipped}、失敗 ${report.summary.failed}`
    : `Summary: scanned ${report.summary.scanned} / skipped ${report.summary.skipped} / failed ${report.summary.failed}`))
  lines.push('')
  return lines.join('\n')
}

export function formatMcpConfigSarif(report: McpConfigAuditReport): string {
  const rules: Array<{
    id: string
    name: string
    shortDescription: { text: string }
    defaultConfiguration: { level: 'error' | 'warning' | 'note' }
  }> = []
  const results: Array<{
    ruleId: string
    ruleIndex: number
    level: 'error' | 'warning' | 'note'
    message: { text: string }
    locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }>
  }> = []

  const levelOf = (severity: SupplyFinding['severity']): 'error' | 'warning' | 'note' => {
    if (severity === 'critical' || severity === 'high') return 'error'
    if (severity === 'medium') return 'warning'
    return 'note'
  }

  for (const finding of report.findings) {
    if (finding.baselined) continue
    let ruleIndex = rules.findIndex(r => r.id === finding.ruleId)
    if (ruleIndex === -1) {
      ruleIndex = rules.push({
        id: finding.ruleId,
        name: finding.title.en,
        shortDescription: { text: finding.description.en },
        defaultConfiguration: { level: levelOf(finding.severity) },
      }) - 1
    }
    results.push({
      ruleId: finding.ruleId,
      ruleIndex,
      level: levelOf(finding.severity),
      message: { text: `${finding.title.en}: ${finding.evidence.snippet}` },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: finding.evidence.file },
          region: { startLine: finding.evidence.line },
        },
      }],
    })
  }

  return JSON.stringify({
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'ultraprobe-supply',
          version: report.version,
          informationUri: 'https://ultralab.tw/probe',
          rules,
        },
      },
      properties: {
        mcpConfigAudit: {
          summary: report.summary,
          servers: report.servers.map(server => ({
            name: server.name,
            file: server.file,
            status: server.status,
            reason: server.reason,
            spec: server.spec,
            path: server.path,
          })),
        },
      },
      results,
    }],
  }, null, 2)
}
