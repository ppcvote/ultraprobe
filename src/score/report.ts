/**
 * ultraprobe — human-readable risk score reports (English and Traditional Chinese)
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { ScoreLang, ScoreReport } from './types.js'

function line(label: string, value: string): string {
  return `${label}: ${value}`
}

function sectionEn(report: ScoreReport): string[] {
  const lines: string[] = []
  lines.push('UltraProbe risk score')
  lines.push(line('Score', `${report.score} / 100`))
  lines.push(line('Grade', report.grade))
  lines.push(line('Rules', report.rulesVersion))
  lines.push(line('Tool', report.version))
  lines.push(line('Time', report.timestamp))
  lines.push('')
  lines.push('Ledger (every point is listed)')
  for (const entry of report.ledger) {
    const sign = entry.points > 0 ? `+${entry.points}` : `${entry.points}`
    lines.push(`  ${sign.padStart(4)}  ${entry.reason.en}`)
  }
  lines.push('')
  lines.push('Underwriting summary')
  lines.push('Key exposures')
  for (const item of report.underwriting.keyExposures) lines.push(`  - ${item.en}`)
  lines.push('Controls in place')
  for (const item of report.underwriting.controlsInPlace) lines.push(`  - ${item.en}`)
  lines.push('Recommended controls')
  for (const item of report.underwriting.recommendedControls) lines.push(`  - ${item.en}`)
  if (report.notes.length > 0) {
    lines.push('')
    lines.push('Notes')
    for (const note of report.notes) lines.push(`  - ${note}`)
  }
  lines.push('')
  lines.push(report.disclaimer.en)
  return lines
}

function sectionZh(report: ScoreReport): string[] {
  const lines: string[] = []
  lines.push('UltraProbe 風險分數')
  lines.push(line('分數', `${report.score} / 100`))
  lines.push(line('等級', report.grade))
  lines.push(line('規則版本', report.rulesVersion))
  lines.push(line('工具版本', report.version))
  lines.push(line('時間', report.timestamp))
  lines.push('')
  lines.push('計分明細（每一分都可追溯）')
  for (const entry of report.ledger) {
    const sign = entry.points > 0 ? `+${entry.points}` : `${entry.points}`
    lines.push(`  ${sign.padStart(4)}  ${entry.reason.zhTW}`)
  }
  lines.push('')
  lines.push('核保摘要')
  lines.push('主要曝險')
  for (const item of report.underwriting.keyExposures) lines.push(`  - ${item.zhTW}`)
  lines.push('既有控制')
  for (const item of report.underwriting.controlsInPlace) lines.push(`  - ${item.zhTW}`)
  lines.push('建議控制')
  for (const item of report.underwriting.recommendedControls) lines.push(`  - ${item.zhTW}`)
  if (report.notes.length > 0) {
    lines.push('')
    lines.push('備註')
    for (const note of report.notes) lines.push(`  - ${note}`)
  }
  lines.push('')
  lines.push(report.disclaimer.zhTW)
  return lines
}

export function formatScoreJson(report: ScoreReport): string {
  return JSON.stringify(report, null, 2)
}

export function formatScoreReport(report: ScoreReport, lang: ScoreLang = 'both'): string {
  if (lang === 'en') return sectionEn(report).join('\n') + '\n'
  if (lang === 'zh-TW') return sectionZh(report).join('\n') + '\n'
  return [...sectionEn(report), '', '────────', '', ...sectionZh(report)].join('\n') + '\n'
}
