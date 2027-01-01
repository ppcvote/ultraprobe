/**
 * ultraprobe — supply-chain scan types
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { Severity } from '../types.js'

export type { Severity }

export type ArtifactKind = 'skill' | 'mcp' | 'npm' | 'pypi' | 'file' | 'directory' | 'rules' | 'workflow' | 'precommit' | 'dockerfile' | 'pkgconfig'

export type SupplySource = 'ultraprobe' | 'skillspector' | 'mcp-scanner' | 'atr'

export type SupplyVerdict = 'dangerous' | 'suspicious' | 'clean' | 'skipped' | 'error'

export interface SupplyRuleText {
  en: string
  zhTW: string
}

export interface SupplyEvidence {
  file: string
  line: number
  snippet: string
}

export interface SupplyFinding {
  /** Tool IDs in untrusted read, private read, outbound order. */
  tools?: string[]
  confidence?: 'high' | 'low'
  ruleId: string
  severity: Severity
  source: SupplySource
  title: SupplyRuleText
  description: SupplyRuleText
  evidence: SupplyEvidence
  itemId: string
  /** Related Agent Threat Rules IDs, when this finding maps to that catalog. */
  atrIds?: string[]
  /** Optional model commentary. Never used to drop a finding or lower severity. */
  explanation?: string
  /** Stable identity used by `--baseline`. Omits line numbers. */
  fingerprint?: string
  /** True when a baseline entry matched this finding. */
  baselined?: boolean
}

export interface SupplyExplanationText {
  en: string
  zhTW: string
}

export interface SupplyExplanationItem {
  itemId: string
  ruleId: string
  file: string
  line: number
  text: SupplyExplanationText
}

/** Separate from verdicts. Present only when `--explain` ran. */
export interface SupplyExplanations {
  status: 'attached' | 'skipped'
  lang: 'en' | 'zh-TW'
  note?: string
  items: SupplyExplanationItem[]
}

export interface SupplyItem {
  id: string
  kind: ArtifactKind
  path: string
  files: string[]
}

export interface SourceStatus {
  source: SupplySource
  status: 'ran' | 'skipped' | 'error'
  note?: string
  version?: string
}

export interface ItemVerdict {
  itemId: string
  verdict: SupplyVerdict
  sources: Array<{
    source: SupplySource
    verdict: SupplyVerdict
    findingCount: number
  }>
  agreed: boolean
}

export interface PackageIntegrity {
  algorithm: 'sha512' | 'sha256'
  expected: string
  actual: string
  ok: boolean
}

export interface PackageScanInfo {
  ecosystem: 'npm' | 'pypi'
  name: string
  version: string
  filename: string
  integrity: PackageIntegrity
}

export interface DepsScanSummary {
  base: string
  compare: string
  maxPackages: number
  scanned: Array<{
    ecosystem: 'npm' | 'pypi'
    name: string
    version: string
    spec: string
    findings: number
    highest: Severity | null
  }>
  skipped: Array<{
    ecosystem: 'npm' | 'pypi'
    name: string
    spec: string
    reason: string
    file: string
  }>
  failed: Array<{
    ecosystem: 'npm' | 'pypi'
    name: string
    spec: string
    error: string
  }>
}

export interface AllScannerStatus {
  id: 'deps' | 'workflows' | 'dockerfiles' | 'precommit' | 'pkgconfig' | 'rules' | 'mcp-config'
  status: 'ran' | 'skipped'
  reason?: string
  files?: number
  findings?: number
}

export interface LockChange {
  id: string
  status: 'added' | 'removed' | 'changed'
  sentences?: Array<{ before?: string; after?: string }>
}

export interface SupplyReport {
  version: string
  timestamp: string
  input: { path: string }
  lock?: { mode: 'write' | 'check'; entries: number; changes: LockChange[] }
  /** Present when the scan downloaded a published npm or PyPI package. */
  package?: PackageScanInfo
  /** Present when `--deps` scanned added or bumped packages. */
  deps?: DepsScanSummary
  /** Present when `--rules` scanned agent instruction files. */
  rules?: { files: number }
  /** Present when `--workflows` scanned GitHub Actions workflow and composite action files. */
  workflows?: { files: number; base?: string; compare?: string }
  /** Present when `--precommit` scanned pre-commit config and hook definition files. */
  precommit?: { files: number; base?: string; compare?: string }
  /** Present when `--dockerfiles` scanned Dockerfile and Containerfile paths. */
  dockerfiles?: { files: number; base?: string; compare?: string }
  /** Present when `--pkgconfig` scanned committed package-manager config files. */
  pkgconfig?: { files: number; base?: string; compare?: string }
  /** Present when `--all` ran the applicable repo scanners in one pass. */
  scanners?: AllScannerStatus[]
  items: SupplyItem[]
  findings: SupplyFinding[]
  sources: SourceStatus[]
  verdicts: ItemVerdict[]
  summary: {
    items: number
    findings: number
    dangerous: number
    highest: Severity | null
    /** Count of findings matched by `--baseline`. */
    baselined?: number
  }
  /** Present when a baseline file was applied. */
  baseline?: { path: string; matched: number }
  /** Optional commentary merged after verdicts are final. Never changes a verdict or severity. */
  explanations?: SupplyExplanations
}

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  note: 0,
}
