/**
 * ultraprobe — risk score types
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { Grade, Severity } from '../types.js'

export type { Grade, Severity }

export type ScoreLang = 'en' | 'zh-TW' | 'both'

export type TriState = boolean | 'unknown'

export interface Bilingual {
  en: string
  zhTW: string
}

/** Deployment exposure. `unknown` means the factor was neither declared nor inferred. */
export interface ExposureFactors {
  shell: TriState
  network: TriState
  credentials: TriState
  mcpServers: number | 'unknown'
  unpinnedDependencies: TriState
  guard: TriState
  ciScanning: TriState
}

export interface NormalizedFinding {
  id: string
  ruleId: string
  severity: Severity
  source: string
  title: Bilingual
  file?: string
  line?: number
  itemId?: string
  lowConfidence?: boolean
  agreementKey: string
}

export interface IngestedInput {
  path: string
  sha256: string
  kind: 'scan' | 'supply' | 'findings' | 'defense' | 'exposure' | 'unknown'
  findings: NormalizedFinding[]
  mcpItemCount: number
  inferred: Partial<ExposureFactors>
  notes: string[]
}

export type LedgerKind = 'finding' | 'agreement' | 'exposure' | 'control' | 'cap' | 'clamp'

export interface LedgerLine {
  id: string
  kind: LedgerKind
  /** Negative deducts from 100; positive is a credit. */
  points: number
  reason: Bilingual
  findingId?: string
  factor?: string
  sources?: string[]
}

export interface UnderwritingSummary {
  keyExposures: Bilingual[]
  controlsInPlace: Bilingual[]
  recommendedControls: Bilingual[]
}

export interface ScoreReport {
  schema: 'ultraprobe.score.v1'
  version: string
  rulesVersion: string
  timestamp: string
  score: number
  grade: Grade
  formula: {
    start: 100
    findingCap: number
    grades: Record<Grade, string>
  }
  exposure: ExposureFactors
  exposureOrigin: Record<keyof ExposureFactors, 'declared' | 'inferred' | 'unknown'>
  findings: NormalizedFinding[]
  ledger: LedgerLine[]
  underwriting: UnderwritingSummary
  inputs: Array<{ path: string; sha256: string; kind: IngestedInput['kind'] }>
  notes: string[]
  disclaimer: Bilingual
}

export const SCORE_RULES_VERSION = 'score-1.0.0'

export const DISCLAIMER: Bilingual = {
  en: 'This score is a deterministic summary of the supplied scan results and declared exposure. It is not a guarantee, not an actuarial rating, and not a substitute for a human review.',
  zhTW: '此分數是依所提供的掃描結果與聲明曝險所做的確定性摘要。它不是保證、不是精算評等，也不能取代人工審查。',
}
