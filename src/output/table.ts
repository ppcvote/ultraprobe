/**
 * ultraprobe — Security Report Table Formatter
 * Beautiful box-drawing table output for CLI
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { ScanReport } from '../types.js'
import { bold, red, green, yellow, dim, cyan, stripAnsi, truncateVisible } from './ansi.js'

function gradeColor(grade: string): (s: string) => string {
  switch (grade) {
    case 'A': return green
    case 'B': return green
    case 'C': return yellow
    case 'D': return yellow
    case 'E': return red
    case 'F': return red
    default: return dim
  }
}

/** Fits `str` to exactly `len` visible characters: cut with an ellipsis if longer, padded if shorter. */
function pad(str: string, len: number): string {
  // Cutting by string length would count the color codes and split them.
  const fitted = truncateVisible(str, len)
  return fitted + ' '.repeat(Math.max(0, len - stripAnsi(fitted).length))
}

function truncate(str: string, max: number): string {
  return str.length > max ? str.slice(0, max - 1) + '\u2026' : str
}

/** `threshold` is only shown in the footer; pass the one the scan was judged against. */
export function formatTable(report: ScanReport, threshold = 60): string {
  const lines: string[] = []
  const W = 72 // inner width

  // Column widths: status(4) + gap(2) + id(24) + gap(2) + name(40)
  const COL_STATUS = 4
  const COL_ID = 24
  const COL_NAME = 38

  // ── Header ──────────────────────────────────────────────
  lines.push('')
  lines.push(cyan(`  ╔${'═'.repeat(W)}╗`))
  lines.push(cyan('  ║') + pad(bold('  ULTRAPROBE  Security Scan Report'), W) + cyan('║'))
  lines.push(cyan(`  ╠${'═'.repeat(W)}╣`))

  // ── Score & Grade ───────────────────────────────────────
  const gc = gradeColor(report.grade)
  const scoreLine = `  Score: ${gc(bold(String(report.score)))}  Grade: ${gc(bold(report.grade))}  Coverage: ${bold(report.defense.coverage)}`
  lines.push(cyan('  ║') + pad(scoreLine, W) + cyan('║'))
  // C2: undefended-but-partial vectors are the likeliest false negatives.
  const lowConf = new Set(report.defense.lowConfidence ?? [])
  const missing = report.defense.undefended.length
  if (missing > 0) {
    const triage = `  Missing: ${bold(String(missing))}  ${dim('low-confidence (partial match, review first):')} ${yellow(bold(String(lowConf.size)))}`
    lines.push(cyan('  ║') + pad(triage, W) + cyan('║'))
  }
  if (report.baseline?.matched) {
    lines.push(cyan('  ║') + pad(`  Baselined: ${bold(String(report.baseline.matched))}`, W) + cyan('║'))
  }
  lines.push(cyan(`  ╠${'═'.repeat(W)}╣`))

  // ── Defense Checks ──────────────────────────────────────
  lines.push(cyan('  ║') + pad(bold('  Defense Checks'), W) + cyan('║'))
  lines.push(cyan('  ╟') + '─'.repeat(W) + cyan('╢'))

  // Header row
  const hdr = `  ${pad('', COL_STATUS)}  ${pad('ID', COL_ID)}  ${pad('Name', COL_NAME)}`
  lines.push(cyan('  ║') + pad(dim(hdr), W) + cyan('║'))
  lines.push(cyan('  ╟') + '─'.repeat(W) + cyan('╢'))

  for (const check of report.defense.checks) {
    const icon = check.defended ? green('\u2714') : lowConf.has(check.id) ? yellow('?') : red('\u2718')
    const idStr = truncate(check.id, COL_ID)
    const nameStr = truncate(check.nameEn, COL_NAME)
    const row = `  ${pad(icon, COL_STATUS)}  ${pad(idStr, COL_ID)}  ${pad(nameStr, COL_NAME)}`
    lines.push(cyan('  ║') + pad(row, W) + cyan('║'))
  }

  // ── PII Summary ─────────────────────────────────────────
  lines.push(cyan(`  ╠${'═'.repeat(W)}╣`))
  lines.push(cyan('  ║') + pad(bold('  PII Detection'), W) + cyan('║'))
  lines.push(cyan('  ╟') + '─'.repeat(W) + cyan('╢'))

  if (report.pii.found === 0) {
    lines.push(cyan('  ║') + pad(`  ${green('No PII detected')}`, W) + cyan('║'))
  } else {
    lines.push(cyan('  ║') + pad(`  ${yellow(`${report.pii.found} PII item(s) found:`)}`, W) + cyan('║'))
    for (const [type, count] of Object.entries(report.pii.types)) {
      lines.push(cyan('  ║') + pad(`    ${red(type)}: ${count}`, W) + cyan('║'))
    }
  }

  // ── Undefended ──────────────────────────────────────────
  if (report.defense.undefended.length > 0) {
    lines.push(cyan(`  ╠${'═'.repeat(W)}╣`))
    lines.push(cyan('  ║') + pad(bold('  Recommendations'), W) + cyan('║'))
    lines.push(cyan('  ╟') + '─'.repeat(W) + cyan('╢'))
    for (const id of report.defense.undefended) {
      const note = lowConf.has(id) ? dim(' (partial, review)') : ''
      lines.push(cyan('  ║') + pad(`  ${yellow('\u2192')} Add defense for: ${bold(id)}${note}`, W) + cyan('║'))
    }
  }

  // ── URL Scan Results ────────────────────────────────────
  if (report.url) {
    const { avs, chatbots } = report.url

    // AVS Composite Score
    lines.push(cyan(`  ╠${'═'.repeat(W)}╣`))
    const avsGc = gradeColor(avs.grade)
    lines.push(cyan('  ║') + pad(`${bold('  AVS Score')}: ${avsGc(bold(String(avs.score)))}  Grade: ${avsGc(bold(avs.grade))}  ${dim('(SEO×0.35 + AEO×0.35 + AAO×0.30)')}`, W) + cyan('║'))

    // SEO
    lines.push(cyan(`  ╠${'═'.repeat(W)}╣`))
    const seoGc = gradeColor(avs.seo.grade)
    lines.push(cyan('  ║') + pad(`${bold('  SEO')}: ${seoGc(bold(String(avs.seo.score)))} ${seoGc(avs.seo.grade)}  ${dim(avs.seo.summary)}`, W) + cyan('║'))
    lines.push(cyan('  ╟') + '─'.repeat(W) + cyan('╢'))
    const seoFails = avs.seo.categories.flatMap(c => c.checks).filter(c => c.status === 'fail').slice(0, 5)
    if (seoFails.length > 0) {
      for (const f of seoFails) {
        lines.push(cyan('  ║') + pad(`  ${red('\u2718')} ${f.name}${f.recommendation ? dim(` — ${truncate(f.recommendation, 45)}`) : ''}`, W) + cyan('║'))
      }
    } else {
      lines.push(cyan('  ║') + pad(`  ${green('All checks passed')}`, W) + cyan('║'))
    }

    // AEO
    lines.push(cyan(`  ╠${'═'.repeat(W)}╣`))
    const aeoGc = gradeColor(avs.aeo.grade)
    lines.push(cyan('  ║') + pad(`${bold('  AEO')}: ${aeoGc(bold(String(avs.aeo.score)))} ${aeoGc(avs.aeo.grade)}  ${dim(avs.aeo.summary)}`, W) + cyan('║'))
    lines.push(cyan('  ╟') + '─'.repeat(W) + cyan('╢'))
    const aeoFails = avs.aeo.categories.flatMap(c => c.checks).filter(c => c.status === 'fail').slice(0, 5)
    if (aeoFails.length > 0) {
      for (const f of aeoFails) {
        lines.push(cyan('  ║') + pad(`  ${red('\u2718')} ${f.name}${f.recommendation ? dim(` — ${truncate(f.recommendation, 45)}`) : ''}`, W) + cyan('║'))
      }
    } else {
      lines.push(cyan('  ║') + pad(`  ${green('All checks passed')}`, W) + cyan('║'))
    }

    // AAO
    lines.push(cyan(`  ╠${'═'.repeat(W)}╣`))
    const aaoGc = gradeColor(avs.aao.grade)
    lines.push(cyan('  ║') + pad(`${bold('  AAO')}: ${aaoGc(bold(String(avs.aao.score)))} ${aaoGc(avs.aao.grade)}  ${dim(avs.aao.summary)}`, W) + cyan('║'))
    lines.push(cyan('  ╟') + '─'.repeat(W) + cyan('╢'))
    const aaoFails = avs.aao.categories.flatMap(c => c.checks).filter(c => c.status === 'fail').slice(0, 5)
    if (aaoFails.length > 0) {
      for (const f of aaoFails) {
        lines.push(cyan('  ║') + pad(`  ${red('\u2718')} ${f.name}${f.recommendation ? dim(` — ${truncate(f.recommendation, 45)}`) : ''}`, W) + cyan('║'))
      }
    } else {
      lines.push(cyan('  ║') + pad(`  ${green('All checks passed')}`, W) + cyan('║'))
    }

    // Chatbots
    if (chatbots.length > 0) {
      lines.push(cyan(`  ╠${'═'.repeat(W)}╣`))
      lines.push(cyan('  ║') + pad(bold('  Chatbot / AI Widget Detection'), W) + cyan('║'))
      lines.push(cyan('  ╟') + '─'.repeat(W) + cyan('╢'))
      for (const cb of chatbots) {
        const conf = cb.confidence === 'HIGH' ? green('HIGH') : yellow('MED')
        lines.push(cyan('  ║') + pad(`  ${bold(cb.name)} ${dim(`(${cb.type})`)}  confidence: ${conf}`, W) + cyan('║'))
      }
    }
  }

  // ── Footer ──────────────────────────────────────────────
  lines.push(cyan(`  ╠${'═'.repeat(W)}╣`))
  const passText = report.pass ? green(bold('PASS')) : red(bold('FAIL'))
  lines.push(cyan('  ║') + pad(`  Result: ${passText}  ${dim(`(threshold: ${threshold})`)}`, W) + cyan('║'))
  lines.push(cyan(`  ╚${'═'.repeat(W)}╝`))
  lines.push(dim(`  ultraprobe v${report.version} — ${report.timestamp}`))
  lines.push('')

  return lines.join('\n')
}
