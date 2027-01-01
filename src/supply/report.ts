/**
 * ultraprobe — supply-chain report formatters
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { bold, dim, red, yellow, green } from '../output/ansi.js'
import { explanationForFinding } from './explain.js'
import { formatChanges } from '../lock/format.js'
import type { SupplyFinding, SupplyReport } from './types.js'

export type SupplyLang = 'en' | 'zh-TW'

export function detectLang(explicit?: string): SupplyLang {
  if (explicit === 'zh-TW' || explicit === 'zh' || explicit === 'zh-Hant') return 'zh-TW'
  if (explicit === 'en' || explicit === 'en-US') return 'en'
  const locale = `${process.env.LC_ALL || process.env.LC_MESSAGES || process.env.LANG || ''}`
  return /^zh([_-]|$)/i.test(locale) ? 'zh-TW' : 'en'
}

function titleOf(finding: SupplyFinding, lang: SupplyLang): string {
  return lang === 'zh-TW' ? finding.title.zhTW : finding.title.en
}

function descOf(finding: SupplyFinding, lang: SupplyLang): string {
  return lang === 'zh-TW' ? finding.description.zhTW : finding.description.en
}

export function formatSupplyJson(report: SupplyReport): string {
  return JSON.stringify(report, null, 2)
}

export function formatSupplyTable(report: SupplyReport, lang: SupplyLang): string {
  const zh = lang === 'zh-TW'
  const lines: string[] = []
  lines.push('')
  lines.push(bold(report.scanners
    ? (zh ? 'UltraProbe 全部掃描' : 'UltraProbe all-scanner scan')
    : report.dockerfiles
    ? (zh ? 'UltraProbe Dockerfile 掃描' : 'UltraProbe Dockerfile scan')
    : report.pkgconfig
    ? (zh ? 'UltraProbe 套件管理設定掃描' : 'UltraProbe package-manager config scan')
    : report.precommit
    ? (zh ? 'UltraProbe pre-commit 掃描' : 'UltraProbe pre-commit scan')
    : report.workflows
    ? (zh ? 'UltraProbe 工作流程掃描' : 'UltraProbe workflow scan')
    : report.rules
      ? (zh ? 'UltraProbe 代理指令檔掃描' : 'UltraProbe agent instruction scan')
      : (zh ? 'UltraProbe 供應鏈掃描' : 'UltraProbe supply-chain scan')))
  lines.push(dim(`${zh ? '路徑' : 'Path'}: ${report.input.path}`))
  if (report.lock) lines.push(formatChanges(report.lock, zh))
  if (report.scanners) {
    lines.push(dim(zh ? '掃描器' : 'Scanners'))
    for (const scanner of report.scanners) {
      if (scanner.status === 'ran') {
        const findings = scanner.findings ?? 0
        const files = scanner.files ?? 0
        lines.push(dim(`  ${zh ? '已執行' : 'ran'}      ${scanner.id}  ${zh ? '檔案' : 'files'}: ${files}  ${zh ? '發現' : 'findings'}: ${findings}`))
      } else {
        lines.push(yellow(`  ${zh ? '已略過' : 'skipped'}  ${scanner.id}  ${scanner.reason ?? ''}`))
      }
    }
  }
  if (report.rules) {
    lines.push(dim(`${zh ? '指令檔' : 'Instruction files'}: ${report.rules.files}`))
  }
  if (report.workflows) {
    lines.push(dim(`${zh ? '工作流程檔' : 'Workflow files'}: ${report.workflows.files}`))
    if (report.workflows.base) {
      lines.push(dim(`${zh ? '基準' : 'Base'}: ${report.workflows.base}`))
      if (report.workflows.compare) lines.push(dim(`${zh ? '比較' : 'Compare'}: ${report.workflows.compare}`))
    }
  }
  if (report.precommit) {
    lines.push(dim(`${zh ? 'pre-commit 檔' : 'Pre-commit files'}: ${report.precommit.files}`))
    if (report.precommit.base) {
      lines.push(dim(`${zh ? '基準' : 'Base'}: ${report.precommit.base}`))
      if (report.precommit.compare) lines.push(dim(`${zh ? '比較' : 'Compare'}: ${report.precommit.compare}`))
    }
  }
  if (report.dockerfiles) {
    lines.push(dim(`${zh ? 'Dockerfile 檔' : 'Dockerfiles'}: ${report.dockerfiles.files}`))
    if (report.dockerfiles.base) {
      lines.push(dim(`${zh ? '基準' : 'Base'}: ${report.dockerfiles.base}`))
      if (report.dockerfiles.compare) lines.push(dim(`${zh ? '比較' : 'Compare'}: ${report.dockerfiles.compare}`))
    }
  }
  if (report.pkgconfig) {
    lines.push(dim(`${zh ? '套件管理設定檔' : 'Package-manager config files'}: ${report.pkgconfig.files}`))
    if (report.pkgconfig.base) {
      lines.push(dim(`${zh ? '基準' : 'Base'}: ${report.pkgconfig.base}`))
      if (report.pkgconfig.compare) lines.push(dim(`${zh ? '比較' : 'Compare'}: ${report.pkgconfig.compare}`))
    }
  }
  if (report.package) {
    const pkg = report.package
    const integrity = pkg.integrity.ok
      ? (zh ? '通過' : 'ok')
      : (zh ? '失敗' : 'failed')
    lines.push(dim(`${zh ? '套件' : 'Package'}: ${pkg.ecosystem}:${pkg.name}@${pkg.version}`))
    lines.push(dim(`${zh ? '完整性' : 'Integrity'}: ${pkg.integrity.algorithm} ${integrity}`))
  }
  if (report.deps) {
    const deps = report.deps
    lines.push(dim(`${zh ? '基準' : 'Base'}: ${deps.base}`))
    lines.push(dim(`${zh ? '比較' : 'Compare'}: ${deps.compare}`))
    lines.push(dim(
      `${zh ? '已掃描' : 'Scanned'}: ${deps.scanned.length}  ${zh ? '略過' : 'Skipped'}: ${deps.skipped.length}  ${zh ? '失敗' : 'Failed'}: ${deps.failed.length}`,
    ))
    for (const item of deps.scanned) {
      lines.push(dim(`  ${zh ? '掃描' : 'scanned'} ${item.spec}  ${zh ? '發現' : 'findings'}: ${item.findings}`))
    }
    for (const item of deps.skipped) {
      lines.push(yellow(`  ${zh ? '略過' : 'skipped'} ${item.ecosystem}:${item.name}  ${item.reason}`))
    }
    for (const item of deps.failed) {
      lines.push(red(`  ${zh ? '失敗' : 'failed'} ${item.spec}  ${item.error}`))
    }
  }
  lines.push(dim(`${zh ? '項目' : 'Items'}: ${report.summary.items}  ${zh ? '發現' : 'Findings'}: ${report.summary.findings}`))
  if (report.summary.baselined) {
    lines.push(dim(`${zh ? '已列入基準' : 'Baselined'}: ${report.summary.baselined}`))
  }
  lines.push('')

  for (const item of report.items) {
    const verdict = report.verdicts.find(v => v.itemId === item.id)
    const label = verdict?.verdict ?? 'clean'
    const paint = label === 'dangerous' ? red : label === 'suspicious' ? yellow : green
    lines.push(`${paint(label.toUpperCase().padEnd(12))} ${item.kind.padEnd(10)} ${item.path}`)
    const mine = report.findings.filter(f => f.itemId === item.id)
    for (const finding of mine) {
      const mark = finding.baselined ? (zh ? '  [已列入基準]' : '  [baselined]') : ''
      lines.push(`  ${finding.severity.padEnd(8)} ${finding.ruleId}  ${titleOf(finding, lang)}${mark}`)
      lines.push(`           ${finding.evidence.file}:${finding.evidence.line}  ${finding.evidence.snippet}`)
      lines.push(dim(`           ${descOf(finding, lang)}`))
      const explanation = explanationForFinding(report, finding, lang)
      if (explanation) lines.push(dim(`           ${zh ? '說明' : 'explanation'}: ${explanation}`))
    }
    if (verdict) {
      const sources = verdict.sources.map(s => `${s.source}=${s.verdict}`).join(', ')
      lines.push(dim(`  ${zh ? '來源' : 'sources'}: ${sources}${verdict.agreed ? '' : zh ? '（不一致）' : ' (disagreed)'}`))
    }
    lines.push('')
  }

  for (const source of report.sources) {
    if (source.status !== 'ran') {
      lines.push(yellow(`${source.source}: ${source.status}${source.note ? ` — ${source.note}` : ''}`))
    }
  }

  if (report.explanations?.status === 'skipped' && report.explanations.note) {
    lines.push(yellow(report.explanations.note))
  }

  const dangerous = report.summary.dangerous
  lines.push(dangerous > 0
    ? red(zh ? `結果：危險（${dangerous} 個項目）` : `Result: DANGEROUS (${dangerous} item(s))`)
    : green(zh ? '結果：未標為危險' : 'Result: no item flagged dangerous'))
  lines.push('')
  return lines.join('\n')
}

export function formatSupplySarif(report: SupplyReport): string {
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
    properties?: { explanation: string; explanationZhTW?: string }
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
      ...(() => {
        const explanation = explanationForFinding(report, finding, 'en')
        const explanationZhTW = explanationForFinding(report, finding, 'zh-TW')
        if (!explanation) return {}
        return {
          properties: {
            explanation,
            ...(explanationZhTW && explanationZhTW !== explanation ? { explanationZhTW } : {}),
          },
        }
      })(),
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
      ...(report.lock || report.explanations || report.package || report.deps || report.rules || report.workflows || report.precommit || report.dockerfiles || report.pkgconfig || report.scanners
        ? {
          properties: {
            ...(report.lock ? { lock: report.lock } : {}),
            ...(report.explanations ? { explanations: report.explanations } : {}),
            ...(report.package ? { package: report.package } : {}),
            ...(report.deps ? { deps: report.deps } : {}),
            ...(report.rules ? { rules: report.rules } : {}),
            ...(report.workflows ? { workflows: report.workflows } : {}),
            ...(report.precommit ? { precommit: report.precommit } : {}),
            ...(report.dockerfiles ? { dockerfiles: report.dockerfiles } : {}),
            ...(report.pkgconfig ? { pkgconfig: report.pkgconfig } : {}),
            ...(report.scanners ? { scanners: report.scanners } : {}),
          },
        }
        : {}),
      results,
    }],
  }, null, 2)
}
