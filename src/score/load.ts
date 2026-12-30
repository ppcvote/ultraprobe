/**
 * ultraprobe — load result JSON files for scoring
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { readFileSync } from 'node:fs'
import { ingestJson, parseExposure } from './ingest.js'
import { sha256Hex } from './hash.js'
import type { ExposureFactors, IngestedInput } from './types.js'

export interface LoadedResults {
  inputs: IngestedInput[]
  declared: Partial<ExposureFactors>
  fileHashes: Array<{ path: string; sha256: string }>
}

export function loadResultFiles(paths: string[], exposurePath?: string): LoadedResults {
  if (paths.length === 0) throw new Error('No results files. Usage: ultraprobe score <results.json...>')
  const inputs: IngestedInput[] = []
  const fileHashes: Array<{ path: string; sha256: string }> = []
  let declared: Partial<ExposureFactors> = {}

  for (const path of paths) {
    let raw: string
    try {
      raw = readFileSync(path, 'utf8')
    } catch {
      throw new Error(`Cannot read ${path}`)
    }
    const sha256 = sha256Hex(raw)
    fileHashes.push({ path, sha256 })
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch {
      throw new Error(`Invalid JSON in ${path}`)
    }
    const ingested = ingestJson(parsed, path, sha256)
    for (const item of ingested) {
      if (item.kind === 'exposure') {
        declared = { ...declared, ...parseExposure(parsed) }
      } else {
        inputs.push(item)
      }
    }
  }

  if (exposurePath) {
    let raw: string
    try {
      raw = readFileSync(exposurePath, 'utf8')
    } catch {
      throw new Error(`Cannot read ${exposurePath}`)
    }
    const sha256 = sha256Hex(raw)
    fileHashes.push({ path: exposurePath, sha256 })
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch {
      throw new Error(`Invalid JSON in ${exposurePath}`)
    }
    declared = { ...declared, ...parseExposure(parsed) }
    inputs.push({
      path: exposurePath, sha256, kind: 'exposure', findings: [], mcpItemCount: 0, inferred: {}, notes: [],
    })
  }

  const scoreable = inputs.filter(i => i.kind === 'scan' || i.kind === 'supply' || i.kind === 'findings' || i.kind === 'defense')
  if (scoreable.length === 0 && Object.keys(declared).length === 0) {
    throw new Error('No scan, supply, findings, or defense JSON was recognised, and no exposure was declared.')
  }

  return { inputs, declared, fileHashes }
}
