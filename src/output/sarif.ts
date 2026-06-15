/**
 * ultraprobe — SARIF 2.1.0 Output Formatter
 * Generates valid SARIF JSON for GitHub Code Scanning
 * Each undefended check = one result
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

import type { ScanReport } from '../types.js'

interface SarifResult {
  ruleId: string
  level: 'error' | 'warning' | 'note'
  message: { text: string }
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string }
      region: { startLine: number }
    }
  }>
}

interface SarifRule {
  id: string
  name: string
  shortDescription: { text: string }
  defaultConfiguration: { level: 'error' | 'warning' | 'note' }
}

export function formatSarif(report: ScanReport): string {
  const rules: SarifRule[] = []
  const results: SarifResult[] = []

  // Undefended checks become results
  for (const check of report.defense.checks) {
    rules.push({
      id: check.id,
      name: check.nameEn,
      shortDescription: { text: `Prompt defense: ${check.nameEn}` },
      defaultConfiguration: { level: check.defended ? 'note' : 'warning' },
    })

    if (!check.defended) {
      results.push({
        ruleId: check.id,
        level: 'warning',
        message: { text: `Missing defense: ${check.nameEn}. ${check.evidence}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: report.input.source === 'file' ? 'prompt-file' : 'stdin' },
            region: { startLine: 1 },
          },
        }],
      })
    }
  }

  // PII findings
  for (const match of report.pii.matches) {
    const ruleId = `pii-${match.type}`
    if (!rules.find(r => r.id === ruleId)) {
      rules.push({
        id: ruleId,
        name: `PII: ${match.type}`,
        shortDescription: { text: `PII detected: ${match.type}` },
        defaultConfiguration: { level: 'error' },
      })
    }
    results.push({
      ruleId,
      level: 'error',
      message: { text: `PII detected: ${match.type} (confidence: ${match.confidence})` },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: report.input.source === 'file' ? 'prompt-file' : 'stdin' },
          region: { startLine: 1 },
        },
      }],
    })
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0' as const,
    runs: [{
      tool: {
        driver: {
          name: 'ultraprobe',
          version: report.version,
          informationUri: 'https://ultralab.tw/probe',
          rules,
        },
      },
      results,
    }],
  }

  return JSON.stringify(sarif, null, 2)
}
