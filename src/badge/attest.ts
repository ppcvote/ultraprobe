/**
 * ultraprobe — verification attestation for a scored set of inputs
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { ScoreReport } from '../score/types.js'
import { hashInputs, sha256Hex } from '../score/hash.js'
import { DISCLAIMER } from '../score/types.js'

export interface Attestation {
  schema: 'ultraprobe.attestation.v1'
  tool: 'ultraprobe'
  toolVersion: string
  rulesVersion: string
  score: number
  grade: ScoreReport['grade']
  timestamp: string
  date: string
  inputs: Array<{ path: string; sha256: string }>
  inputsHash: string
  scoreReportHash: string
  disclaimer: typeof DISCLAIMER
}

export function utcDate(timestamp: string): string {
  const d = new Date(timestamp)
  if (Number.isNaN(d.getTime())) throw new Error(`Invalid timestamp: ${timestamp}`)
  return d.toISOString().slice(0, 10)
}

export function buildAttestation(
  report: ScoreReport,
  fileHashes: Array<{ path: string; sha256: string }>,
  scoreJson: string,
  date = utcDate(report.timestamp),
): Attestation {
  const inputs = [...fileHashes].sort((a, b) => a.path.localeCompare(b.path) || a.sha256.localeCompare(b.sha256))
  return {
    schema: 'ultraprobe.attestation.v1',
    tool: 'ultraprobe',
    toolVersion: report.version,
    rulesVersion: report.rulesVersion,
    score: report.score,
    grade: report.grade,
    timestamp: report.timestamp,
    date,
    inputs,
    inputsHash: hashInputs(inputs.map(i => i.sha256)),
    scoreReportHash: sha256Hex(scoreJson),
    disclaimer: DISCLAIMER,
  }
}
