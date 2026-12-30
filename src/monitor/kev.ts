/**
 * ultraprobe — CISA KEV heuristic matching against declared dependencies
 * Matches product / vendor / CPE-like strings to package names. Not a vulnerability scanner.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { DependencyRef, KevMatch, NormalizedFinding } from './types.js'
import { fingerprintOf } from './types.js'
import { fetchAllowlistedJson, KEV_URL, type FetchLike } from './fetch.js'

export interface KevCatalog {
  catalogVersion?: string
  vulnerabilities: Array<{
    cveID: string
    vendorProject: string
    product: string
    vulnerabilityName: string
    notes?: string
  }>
}

const GENERIC = new Set([
  'server', 'client', 'linux', 'windows', 'android', 'ios', 'macos', 'http', 'https',
  'core', 'agent', 'plugin', 'service', 'manager', 'console', 'desktop', 'mobile',
  'cloud', 'data', 'file', 'system', 'network', 'security', 'update', 'office',
])

export function parseKevCatalog(raw: unknown): KevCatalog {
  if (!raw || typeof raw !== 'object') throw new Error('KEV feed is not an object')
  const obj = raw as Record<string, unknown>
  const list = Array.isArray(obj.vulnerabilities) ? obj.vulnerabilities : []
  return {
    catalogVersion: typeof obj.catalogVersion === 'string' ? obj.catalogVersion : undefined,
    vulnerabilities: list.flatMap(item => {
      if (!item || typeof item !== 'object') return []
      const row = item as Record<string, unknown>
      if (typeof row.cveID !== 'string' || typeof row.product !== 'string') return []
      return [{
        cveID: row.cveID,
        vendorProject: String(row.vendorProject ?? ''),
        product: row.product,
        vulnerabilityName: String(row.vulnerabilityName ?? row.cveID),
        notes: typeof row.notes === 'string' ? row.notes : undefined,
      }]
    }),
  }
}

function tokens(value: string): string[] {
  return value.toLowerCase().split(/[^a-z0-9]+/).filter(t => t.length >= 3 && !GENERIC.has(t))
}

function normalizePkg(name: string): string {
  return name.toLowerCase().replace(/^@[^/]+\//, '')
}

function cpeProduct(notes: string | undefined): string[] {
  if (!notes) return []
  return [...notes.matchAll(/cpe:2\.3:[aho]:[^:]+:([^:]+):/gi)].map(m => m[1].replace(/_/g, '-').toLowerCase())
}

/** Heuristic: package name equals or contains a KEV product token, or a CPE product if notes include one. */
export function matchKev(catalog: KevCatalog, deps: DependencyRef[]): KevMatch[] {
  const matches: KevMatch[] = []
  const seen = new Set<string>()
  for (const dep of deps) {
    const pkg = normalizePkg(dep.name)
    if (pkg.length < 3 || GENERIC.has(pkg)) continue
    for (const vuln of catalog.vulnerabilities) {
      const productTokens = tokens(vuln.product)
      const vendorTokens = tokens(vuln.vendorProject)
      const cpes = cpeProduct(vuln.notes)
      const nameHit = productTokens.includes(pkg) || vendorTokens.includes(pkg) || pkg === vuln.product.toLowerCase()
      const cpeHit = cpes.includes(pkg)
      if (!nameHit && !cpeHit) continue
      const key = `${vuln.cveID}|${dep.name}|${dep.file}`
      if (seen.has(key)) continue
      seen.add(key)
      matches.push({
        cveID: vuln.cveID,
        vendorProject: vuln.vendorProject,
        product: vuln.product,
        vulnerabilityName: vuln.vulnerabilityName,
        packageName: dep.name,
        packageFile: dep.file,
        match: cpeHit && !nameHit ? 'cpe' : 'name',
        heuristic: true,
      })
    }
  }
  return matches
}

export function kevFindings(matches: KevMatch[]): NormalizedFinding[] {
  return matches.map(match => ({
    fingerprint: fingerprintOf(['kev', match.cveID, match.packageName, match.packageFile]),
    id: match.cveID,
    source: 'kev' as const,
    severity: 'high' as const,
    title: `${match.cveID} heuristic match: ${match.packageName} ~ ${match.product}`,
    path: match.packageFile,
    detail: `${match.vulnerabilityName}. Heuristic name/CPE match, not a confirmed vulnerable version.`,
    labels: ['heuristic', 'kev', match.match],
  }))
}

export async function loadKevCatalog(fetchImpl?: FetchLike): Promise<KevCatalog> {
  return parseKevCatalog(await fetchAllowlistedJson(KEV_URL, fetchImpl))
}
