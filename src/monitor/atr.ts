/**
 * ultraprobe — optional ATR rule index matching
 * Relates current findings to Agent Threat Rules by OWASP codes and CVE overlap.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { AtrMatch, NormalizedFinding } from './types.js'
import { fetchAllowlistedJson, ATR_INDEX_URL, type FetchLike } from './fetch.js'

export interface AtrRule {
  id: string
  title: string
  category: string
  severity: string
  cves: string[]
  owasp_llm: string[]
  owasp_agentic: string[]
}

export interface AtrIndex {
  generated_at?: string
  rules: AtrRule[]
}

const FINDING_OWASP: Record<string, { llm?: string[]; asi?: string[] }> = {
  'role-escape': { llm: ['LLM01:2025'] },
  'instruction-override': { llm: ['LLM01:2025'] },
  'data-leakage': { llm: ['LLM02:2025', 'LLM07:2025'] },
  'indirect-injection': { llm: ['LLM01:2025'], asi: ['ASI01'] },
  'supply-prompt-injection': { llm: ['LLM01:2025'], asi: ['ASI01'] },
  'supply-hidden-unicode': { llm: ['LLM01:2025'] },
  'supply-ssh-keys': { llm: ['LLM02:2025'], asi: ['ASI03'] },
  'supply-dotenv': { llm: ['LLM02:2025'] },
  'supply-cloud-credentials': { llm: ['LLM02:2025'] },
  'supply-install-hooks': { llm: ['LLM03:2025'], asi: ['ASI04'] },
  'supply-download-exec': { asi: ['ASI05'] },
  'code-execution-guard': { asi: ['ASI05'] },
  'skill-provenance': { asi: ['ASI04'] },
}

function codes(list: string[] | undefined): string[] {
  return (list ?? []).map(c => c.replace(/:20\d\d$/, '').toUpperCase())
}

export function parseAtrIndex(raw: unknown): AtrIndex {
  if (!raw || typeof raw !== 'object') throw new Error('ATR index is not an object')
  const obj = raw as Record<string, unknown>
  const rules = Array.isArray(obj.rules) ? obj.rules : []
  return {
    generated_at: typeof obj.generated_at === 'string' ? obj.generated_at : undefined,
    rules: rules.flatMap(item => {
      if (!item || typeof item !== 'object') return []
      const row = item as Record<string, unknown>
      if (typeof row.id !== 'string') return []
      return [{
        id: row.id,
        title: String(row.title ?? row.id),
        category: String(row.category ?? ''),
        severity: String(row.severity ?? 'medium'),
        cves: Array.isArray(row.cves) ? row.cves.map(String) : [],
        owasp_llm: Array.isArray(row.owasp_llm) ? row.owasp_llm.map(String) : [],
        owasp_agentic: Array.isArray(row.owasp_agentic) ? row.owasp_agentic.map(String) : [],
      }]
    }),
  }
}

/** Heuristic: ATR rules whose OWASP codes overlap a finding, or whose CVEs overlap KEV hits. */
export function matchAtr(index: AtrIndex, findings: NormalizedFinding[], kevCves: string[] = []): AtrMatch[] {
  const kev = new Set(kevCves)
  const matches: AtrMatch[] = []
  const seen = new Set<string>()
  for (const finding of findings) {
    const mapped = FINDING_OWASP[finding.id]
    for (const rule of index.rules) {
      const llmHit = mapped?.llm?.some(code => codes(rule.owasp_llm).includes(code.replace(/:20\d\d$/, '')))
      const asiHit = mapped?.asi?.some(code => codes(rule.owasp_agentic).some(r => r.startsWith(code)))
      const cveHit = rule.cves.some(cve => kev.has(cve) || finding.id === cve)
      if (!llmHit && !asiHit && !cveHit) continue
      const key = `${rule.id}|${finding.fingerprint}`
      if (seen.has(key)) continue
      seen.add(key)
      matches.push({
        id: rule.id,
        title: rule.title,
        category: rule.category,
        severity: rule.severity,
        findingId: finding.id,
        reason: cveHit ? 'CVE overlap with a KEV or finding id' : 'OWASP code overlap',
        heuristic: true,
      })
      if (matches.length >= 50) return matches
    }
  }
  return matches
}

export async function loadAtrIndex(fetchImpl?: FetchLike): Promise<AtrIndex> {
  return parseAtrIndex(await fetchAllowlistedJson(ATR_INDEX_URL, fetchImpl))
}
