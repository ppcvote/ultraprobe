/**
 * ultraprobe — monitor types
 * Normalized findings so scan JSON, supply JSON, and SARIF can share one baseline.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { Severity } from '../types.js'

export type FindingSource = 'scan' | 'supply' | 'sarif' | 'kev' | 'atr' | 'generic'

export interface NormalizedFinding {
  /** Stable identity used to diff baselines. */
  fingerprint: string
  id: string
  source: FindingSource
  severity: Severity
  title: string
  path?: string
  line?: number
  detail?: string
  /** Extra labels, e.g. heuristic KEV matches. */
  labels?: string[]
}

export interface DependencyRef {
  name: string
  version?: string
  ecosystem: 'npm' | 'pypi' | 'unknown'
  file: string
}

export interface KevMatch {
  cveID: string
  vendorProject: string
  product: string
  vulnerabilityName: string
  packageName: string
  packageFile: string
  match: 'name' | 'cpe'
  heuristic: true
}

export interface AtrMatch {
  id: string
  title: string
  category: string
  severity: string
  findingId: string
  reason: string
  heuristic: true
}

export interface MonitorSnapshot {
  kind: 'ultraprobe-monitor'
  version: string
  timestamp: string
  root: string
  findings: NormalizedFinding[]
  dependencies: DependencyRef[]
  kev?: {
    catalogVersion?: string
    fetched: boolean
    matches: KevMatch[]
    note: string
  }
  atr?: {
    fetched: boolean
    matches: AtrMatch[]
    note: string
  }
  notes: string[]
}

export interface FindingDiff {
  added: NormalizedFinding[]
  resolved: NormalizedFinding[]
  unchanged: NormalizedFinding[]
}

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  note: 0,
}

export function fingerprintOf(parts: Array<string | number | undefined>): string {
  return parts.map(p => String(p ?? '')).join('|')
}
