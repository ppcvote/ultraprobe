/**
 * ultraprobe — diff two monitor snapshots or finding lists
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { ingestReport } from './ingest.js'
import type { FindingDiff, NormalizedFinding } from './types.js'

export function diffFindings(previous: NormalizedFinding[], current: NormalizedFinding[]): FindingDiff {
  const prev = new Map(previous.map(f => [f.fingerprint, f]))
  const curr = new Map(current.map(f => [f.fingerprint, f]))
  const added: NormalizedFinding[] = []
  const resolved: NormalizedFinding[] = []
  const unchanged: NormalizedFinding[] = []
  for (const [key, finding] of curr) {
    if (prev.has(key)) unchanged.push(finding)
    else added.push(finding)
  }
  for (const [key, finding] of prev) {
    if (!curr.has(key)) resolved.push(finding)
  }
  return { added, resolved, unchanged }
}

export function diffReports(previous: unknown, current: unknown): FindingDiff {
  return diffFindings(ingestReport(previous), ingestReport(current))
}
