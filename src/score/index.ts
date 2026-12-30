/**
 * ultraprobe — risk score public surface (import from this module, not the package root,
 * so the browser bundle of the core SDK stays free of Node file I/O).
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export { computeScore, scoreToGrade, FINDING_BASE, FINDING_CAP, EXPOSURE_POINTS } from './formula.js'
export { ingestJson, parseExposure } from './ingest.js'
export { formatScoreJson, formatScoreReport } from './report.js'
export { sha256Hex, hashInputs } from './hash.js'
export { SCORE_RULES_VERSION, DISCLAIMER } from './types.js'
export type {
  ScoreReport, ScoreLang, ExposureFactors, NormalizedFinding, LedgerLine, IngestedInput, UnderwritingSummary,
} from './types.js'
