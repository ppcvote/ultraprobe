/**
 * ultraprobe — SARIF 2.1.0 Output Formatter
 * Generates valid SARIF JSON for GitHub Code Scanning
 * Each undefended check = one result
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { ScanReport } from '../types.js'

interface SarifResult {
  ruleId: string
  ruleIndex: number
  level: 'error' | 'warning' | 'note'
  message: { text: string }
  locations: Array<{
    physicalLocation: {
      artifactLocation: ArtifactLocation
      region: { startLine: number }
    }
  }>
}

interface SarifRule {
  id: string
  name: string
  shortDescription: { text: string }
  defaultConfiguration: { level: 'error' | 'warning' | 'note' }
}

interface ArtifactLocation {
  uri: string
  uriBaseId?: string
}

/** Percent-encodes each path segment and keeps the "/" separators. */
const encodePath = (path: string) => path.split('/').map(encodeURIComponent).join('/')

/**
 * Where the scanned text lives, as a SARIF artifactLocation (SARIF 2.1.0, 3.4).
 * - A relative file path stays relative to the directory the scan ran in, which is
 *   the repository root in CI, with uriBaseId "%SRCROOT%" (3.4.4: SHOULD for a relative reference).
 * - An absolute file path becomes a file:// URI, without uriBaseId (3.4.4: SHALL be absent),
 *   because a relative reference must not start with "/" (3.4.3).
 *   A Windows share (\\server\share\file) becomes file://server/share/file (RFC 8089).
 *   An absolute path names the machine the scan ran on: pass a relative path to keep it out.
 * - "." and ".." segments of a relative path are resolved. A path that still leaves the
 *   scan directory ("../prompt.txt") has no place under %SRCROOT%, so it gets the
 *   placeholder "prompt-file", as does an empty path.
 * - Text that did not come from a file has no artifact, so the URI names the source.
 */
export function artifactLocation(input: ScanReport['input']): ArtifactLocation {
  if (input.source !== 'file') return { uri: input.source }
  // A report built by hand may not say which file it was: keep the old placeholder.
  if (!input.path) return { uri: 'prompt-file' }
  const path = input.path.replace(/\\/g, '/')
  const drive = /^[A-Za-z]:\//.exec(path)
  if (drive) return { uri: `file:///${drive[0]}${encodePath(path.slice(drive[0].length))}` }
  if (path.startsWith('//')) return { uri: `file://${encodePath(path.replace(/^\/+/, ''))}` }
  if (path.startsWith('/')) return { uri: `file://${encodePath(path)}` }
  const relative = resolveDots(path)
  if (relative === null) return { uri: 'prompt-file' }
  return { uri: encodePath(relative), uriBaseId: '%SRCROOT%' }
}

/** "a/./b/../c" → "a/c". null when the path is empty or leaves its base ("../x", "a/../.."). */
function resolveDots(path: string): string | null {
  const out: string[] = []
  for (const segment of path.split('/')) {
    if (segment === '' || segment === '.') continue
    if (segment === '..') {
      if (out.length === 0) return null
      out.pop()
    } else {
      out.push(segment)
    }
  }
  return out.length > 0 ? out.join('/') : null
}

export function formatSarif(report: ScanReport): string {
  const rules: SarifRule[] = []
  const results: SarifResult[] = []
  const location = artifactLocation(report.input)

  // Undefended checks become results. A rule describes the check, not this scan,
  // so its default level is the same whether or not this prompt is defended.
  for (const check of report.defense.checks) {
    const ruleIndex = rules.push({
      id: check.id,
      name: check.nameEn,
      shortDescription: { text: `Prompt defense: ${check.nameEn}` },
      defaultConfiguration: { level: 'warning' },
    }) - 1

    if (!check.defended && check.baselined !== true) {
      // C2: a partial match is a triage note, not a confirmed gap.
      const low = (report.defense.lowConfidence ?? []).includes(check.id)
      results.push({
        ruleId: check.id,
        ruleIndex,
        level: low ? 'note' : 'warning',
        message: { text: low
          ? `Possibly missing defense (low confidence, partial match): ${check.nameEn}. ${check.evidence}`
          : `Missing defense: ${check.nameEn}. ${check.evidence}` },
        locations: [{
          physicalLocation: {
            artifactLocation: location,
            region: { startLine: 1 },  // the defense is missing from the whole text
          },
        }],
      })
    }
  }

  // PII findings
  for (const match of report.pii.matches) {
    if (match.baselined) continue
    const ruleId = `pii-${match.type}`
    let ruleIndex = rules.findIndex(r => r.id === ruleId)
    if (ruleIndex === -1) {
      ruleIndex = rules.push({
        id: ruleId,
        name: `PII: ${match.type}`,
        shortDescription: { text: `PII detected: ${match.type}` },
        defaultConfiguration: { level: 'error' },
      }) - 1
    }
    results.push({
      ruleId,
      ruleIndex,
      level: 'error',
      message: { text: `PII detected: ${match.type} (confidence: ${match.confidence})` },
      locations: [{
        physicalLocation: {
          artifactLocation: location,
          region: { startLine: match.line ?? 1 },
        },
      }],
    })
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0' as const,
    runs: [{
      tool: {
        driver: {
          name: 'ultraprobe',
          version: report.version,
          informationUri: 'https://ultralab.tw/probe',
          rules,
        },
      },
      results,
    }],
  }

  return JSON.stringify(sarif, null, 2)
}
