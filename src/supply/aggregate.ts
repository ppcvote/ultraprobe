/**
 * Cross-compare UltraProbe rules with optional external scanners.
 * If any source says dangerous, the item is dangerous. Agreement is reported.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { ItemVerdict, SupplyFinding, SupplyItem, SupplySource, SupplyVerdict } from './types.js'

function verdictFromFindings(findings: SupplyFinding[]): SupplyVerdict {
  if (findings.some(f => f.severity === 'critical' || f.severity === 'high')) return 'dangerous'
  if (findings.length > 0) return 'suspicious'
  return 'clean'
}

export function aggregateVerdicts(
  items: SupplyItem[],
  findings: SupplyFinding[],
  external: Array<{ source: SupplySource; status: 'ran' | 'skipped' | 'error'; itemVerdicts: Record<string, SupplyVerdict> }>,
): ItemVerdict[] {
  return items.map(item => {
    const sources: ItemVerdict['sources'] = []
    const own = findings.filter(f => f.itemId === item.id && f.source === 'ultraprobe')
    sources.push({ source: 'ultraprobe', verdict: verdictFromFindings(own), findingCount: own.length })

    for (const ext of external) {
      if (ext.status !== 'ran') {
        sources.push({ source: ext.source, verdict: ext.status === 'error' ? 'error' : 'skipped', findingCount: 0 })
        continue
      }
      const mine = findings.filter(f => f.itemId === item.id && f.source === ext.source)
      const declared = ext.itemVerdicts[item.id]
      const verdict = declared ?? verdictFromFindings(mine)
      sources.push({ source: ext.source, verdict, findingCount: mine.length })
    }

    const active = sources.filter(s => s.verdict !== 'skipped' && s.verdict !== 'error')
    const dangerous = active.some(s => s.verdict === 'dangerous')
    const suspicious = active.some(s => s.verdict === 'suspicious')
    const verdict: SupplyVerdict = dangerous ? 'dangerous' : suspicious ? 'suspicious' : 'clean'
    const agreed = active.length <= 1 || active.every(s => s.verdict === active[0].verdict)
    return { itemId: item.id, verdict, sources, agreed }
  })
}
