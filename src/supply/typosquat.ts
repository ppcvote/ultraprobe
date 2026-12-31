/**
 * ultraprobe — offline typosquat / look-alike package name check.
 * Compares a candidate name with a bundled popular-package list. No network.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Severity } from '../types.js'
import type { SupplyFinding, SupplyReport } from './types.js'

export type PackageEcosystem = 'npm' | 'pypi'

export interface TyposquatHit {
  name: string
  popular: string
  reason: 'edit-distance' | 'separator' | 'scope' | 'homoglyph' | 'normalization'
  distance: number
  /** True when the pair may be an unrelated sibling rather than a close typo. */
  sibling?: boolean
}

interface PopularFile {
  npm: string[]
  pypi: string[]
}

interface IndexedName {
  raw: string
  lower: string
  pep503: string
  skeleton: string
}

interface EcosystemIndex {
  names: IndexedName[]
  popular: Set<string>
  byPep503: Map<string, IndexedName[]>
  bySkeleton: Map<string, IndexedName[]>
  byTypesKey: Map<string, IndexedName[]>
  byDelete: Map<string, IndexedName[]>
  tokenOwners: Map<string, Set<string>>
}

const RISK_RULES = new Set([
  'supply-package-lifecycle',
  'supply-package-setup-py',
  'supply-install-hooks',
  'supply-download-exec',
])

let cached: { npm: EcosystemIndex; pypi: EcosystemIndex } | null = null

function dataPath(): string {
  return join(dirname(fileURLToPath(import.meta.url)), 'popular-packages.json')
}

function loadPopularFile(): PopularFile {
  const raw = JSON.parse(readFileSync(dataPath(), 'utf8')) as unknown
  if (!raw || typeof raw !== 'object') throw new Error('popular-packages.json is not an object')
  const rec = raw as Record<string, unknown>
  if (!Array.isArray(rec.npm) || !Array.isArray(rec.pypi)) {
    throw new Error('popular-packages.json is missing npm or pypi arrays')
  }
  return {
    npm: rec.npm.filter((item): item is string => typeof item === 'string' && item.trim() !== ''),
    pypi: rec.pypi.filter((item): item is string => typeof item === 'string' && item.trim() !== ''),
  }
}

/** PEP 503: lowercase and collapse runs of -, _, and . to a single hyphen. */
export function pep503Normalize(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, '-')
}

function npmKey(name: string): string {
  return name.trim().toLowerCase()
}

/** Fold common homoglyphs: rn→m, 0→o, 1→l. */
export function homoglyphSkeleton(name: string): string {
  return pep503Normalize(name).replace(/rn/g, 'm').replace(/0/g, 'o').replace(/1/g, 'l')
}

function typesKeys(name: string): string[] {
  const lower = npmKey(name)
  const keys: string[] = []
  const scoped = /^@types\/(.+)$/.exec(lower)
  if (scoped) {
    const rest = scoped[1]
    keys.push(`types-${rest}`, `types_${rest}`, `types.${rest}`)
  }
  const dashed = /^types[-_.](.+)$/.exec(lower)
  if (dashed) keys.push(`@types/${dashed[1]}`)
  return keys
}

function indexNames(names: string[], ecosystem: PackageEcosystem): EcosystemIndex {
  const indexed: IndexedName[] = []
  const popular = new Set<string>()
  const byPep503 = new Map<string, IndexedName[]>()
  const bySkeleton = new Map<string, IndexedName[]>()
  const byTypesKey = new Map<string, IndexedName[]>()
  const byDelete = new Map<string, IndexedName[]>()
  const tokenOwners = new Map<string, Set<string>>()

  const push = (map: Map<string, IndexedName[]>, key: string, item: IndexedName) => {
    const list = map.get(key)
    if (list) list.push(item)
    else map.set(key, [item])
  }

  for (const raw of names) {
    const lower = npmKey(raw)
    const item: IndexedName = {
      raw,
      lower,
      pep503: pep503Normalize(raw),
      skeleton: homoglyphSkeleton(raw),
    }
    indexed.push(item)
    const owner = ecosystem === 'pypi' ? item.pep503 : lower
    popular.add(owner)
    push(byPep503, item.pep503, item)
    push(bySkeleton, item.skeleton, item)
    for (const key of typesKeys(raw)) push(byTypesKey, key, item)
    const compare = ecosystem === 'pypi' ? item.pep503 : item.lower
    for (const variant of deleteVariants(compare, 2)) push(byDelete, variant, item)
    for (const token of new Set(nameTokens(compare))) {
      const owners = tokenOwners.get(token)
      if (owners) owners.add(owner)
      else tokenOwners.set(token, new Set([owner]))
    }
  }
  return { names: indexed, popular, byPep503, bySkeleton, byTypesKey, byDelete, tokenOwners }
}

function deleteVariants(word: string, max: number): string[] {
  const seen = new Set<string>([word])
  let frontier = [word]
  for (let depth = 0; depth < max; depth++) {
    const next: string[] = []
    for (const item of frontier) {
      for (let i = 0; i < item.length; i++) {
        const variant = item.slice(0, i) + item.slice(i + 1)
        if (seen.has(variant)) continue
        seen.add(variant)
        next.push(variant)
      }
    }
    frontier = next
  }
  return [...seen]
}

function indexes(): { npm: EcosystemIndex; pypi: EcosystemIndex } {
  if (!cached) {
    const file = loadPopularFile()
    cached = { npm: indexNames(file.npm, 'npm'), pypi: indexNames(file.pypi, 'pypi') }
  }
  return cached
}

export function isPopularPackage(ecosystem: PackageEcosystem, name: string): boolean {
  const index = indexes()[ecosystem]
  if (ecosystem === 'pypi') return index.popular.has(pep503Normalize(name))
  return index.popular.has(npmKey(name))
}

/**
 * Optimal-string-alignment Damerau-Levenshtein distance, with a max cutoff.
 * Adjacent transpositions count as one edit.
 */
export function damerauLevenshtein(a: string, b: string, max = 2): number {
  if (a === b) return 0
  const al = a.length
  const bl = b.length
  if (Math.abs(al - bl) > max) return max + 1
  if (al === 0) return bl
  if (bl === 0) return al

  const prevPrev = new Array<number>(bl + 1)
  const prev = new Array<number>(bl + 1)
  const cur = new Array<number>(bl + 1)
  for (let j = 0; j <= bl; j++) prev[j] = j

  for (let i = 1; i <= al; i++) {
    cur[0] = i
    let rowMin = cur[0]
    const ca = a.charCodeAt(i - 1)
    for (let j = 1; j <= bl; j++) {
      const cost = ca === b.charCodeAt(j - 1) ? 0 : 1
      let value = Math.min(prev[j]! + 1, cur[j - 1]! + 1, prev[j - 1]! + cost)
      if (i > 1 && j > 1 && ca === b.charCodeAt(j - 2) && a.charCodeAt(i - 2) === b.charCodeAt(j - 1)) {
        value = Math.min(value, (i > 2 ? prevPrev[j - 2]! : j - 2) + 1)
      }
      cur[j] = value
      if (value < rowMin) rowMin = value
    }
    if (rowMin > max) return max + 1
    for (let j = 0; j <= bl; j++) prevPrev[j] = prev[j]!
    for (let j = 0; j <= bl; j++) prev[j] = cur[j]!
  }
  return prev[bl]!
}

function maxDistanceFor(a: string, b: string): number {
  return Math.max(a.length, b.length) >= 10 ? 2 : 1
}

/** Split a package name on -, _, and . into whole tokens. */
export function nameTokens(name: string): string[] {
  return name.trim().toLowerCase().split(/[-_.]+/).filter(token => token.length > 0)
}

function npmScope(name: string): string | null {
  const match = /^(@[^/]+)\//.exec(npmKey(name))
  return match ? match[1]! : null
}

function ownerKey(ecosystem: PackageEcosystem, name: string): string {
  return ecosystem === 'pypi' ? pep503Normalize(name) : npmKey(name)
}

function otherTokenCount(
  index: EcosystemIndex,
  token: string,
  excludeA: string,
  excludeB: string,
): number {
  const owners = index.tokenOwners.get(token)
  if (!owners) return 0
  let count = 0
  for (const owner of owners) {
    if (owner !== excludeA && owner !== excludeB) count++
  }
  return count
}

function isRealCorpusToken(
  ecosystem: PackageEcosystem,
  index: EcosystemIndex,
  token: string,
  excludeA: string,
  excludeB: string,
): boolean {
  if (index.popular.has(ecosystem === 'pypi' ? pep503Normalize(token) : token)) return true
  return otherTokenCount(index, token, excludeA, excludeB) >= 3
}

/**
 * Legitimate sibling packages often swap one whole token
 * (`linux-arm` / `linux-arm64`, `less-loader` / `css-loader`).
 * Token-level typos such as `color` / `colour` stay flagged.
 */
function isVariantFamily(
  ecosystem: PackageEcosystem,
  candidate: string,
  popular: string,
  index: EcosystemIndex,
): boolean {
  const left = nameTokens(compareTarget(ecosystem, candidate))
  const right = nameTokens(compareTarget(ecosystem, popular))
  if (left.length === 0 || left.length !== right.length) return false
  let diff = -1
  for (let i = 0; i < left.length; i++) {
    if (left[i] === right[i]) continue
    if (diff !== -1) return false
    diff = i
  }
  if (diff === -1) return false
  const a = left[diff]!
  const b = right[diff]!
  if (a.length < 3 || b.length < 3) return false
  const plural = a === `${b}s` || b === `${a}s` || a === `${b}es` || b === `${a}es`
  if (!plural && damerauLevenshtein(a, b, 2) <= maxDistanceFor(a, b)) return false
  const excludeA = ownerKey(ecosystem, candidate)
  const excludeB = ownerKey(ecosystem, popular)
  return isRealCorpusToken(ecosystem, index, a, excludeA, excludeB)
    && isRealCorpusToken(ecosystem, index, b, excludeA, excludeB)
}

function stripNameSeparators(name: string): string {
  return npmKey(name).replace(/[-_.]/g, '')
}

function skipLookalike(
  ecosystem: PackageEcosystem,
  candidate: string,
  popular: string,
  reason: TyposquatHit['reason'],
  index: EcosystemIndex,
): boolean {
  if (ecosystem === 'npm' && reason === 'edit-distance') {
    const candidateScope = npmScope(candidate)
    const popularScope = npmScope(popular)
    if (candidateScope && popularScope && candidateScope === popularScope) return true
  }
  return isVariantFamily(ecosystem, candidate, popular, index)
}

function isUnrelatedSiblingHit(
  ecosystem: PackageEcosystem,
  candidate: string,
  popular: string,
  reason: TyposquatHit['reason'],
  distance: number,
): boolean {
  if (ecosystem !== 'npm' || reason !== 'edit-distance') return false
  const candidateScope = npmScope(candidate)
  const popularScope = npmScope(popular)
  if (distance === 2 && !candidateScope && !popularScope) return true
  const stripped = stripNameSeparators(candidate)
  return stripped === stripNameSeparators(popular) && stripped.length > 8
}

function makeHit(
  ecosystem: PackageEcosystem,
  name: string,
  popular: string,
  reason: TyposquatHit['reason'],
  distance: number,
): TyposquatHit {
  const hit: TyposquatHit = { name, popular, reason, distance }
  if (isUnrelatedSiblingHit(ecosystem, name, popular, reason, distance)) hit.sibling = true
  return hit
}

function firstDifferent(candidates: IndexedName[] | undefined, candidateLower: string): IndexedName | undefined {
  if (!candidates) return undefined
  return candidates.find(item => item.lower !== candidateLower)
}

function compareTarget(ecosystem: PackageEcosystem, name: string): string {
  return ecosystem === 'pypi' ? pep503Normalize(name) : npmKey(name)
}

/** Return a look-alike hit, or null when the name is popular or unlike the list. */
export function findTyposquat(ecosystem: PackageEcosystem, name: string): TyposquatHit | null {
  const trimmed = name.trim()
  if (!trimmed) return null
  if (isPopularPackage(ecosystem, trimmed)) return null

  const index = indexes()[ecosystem]
  const lower = npmKey(trimmed)
  const pep = pep503Normalize(trimmed)
  const skeleton = homoglyphSkeleton(trimmed)

  const sepHit = firstDifferent(index.byPep503.get(pep), lower)
  if (sepHit) {
    const reason = ecosystem === 'pypi' ? 'normalization' : 'separator'
    if (!skipLookalike(ecosystem, trimmed, sepHit.raw, reason, index)) {
      return makeHit(ecosystem, trimmed, sepHit.raw, reason, 0)
    }
  }

  if (ecosystem === 'npm') {
    const jsStem = /^(.*)\.js$/.exec(lower)
    if (jsStem?.[1] && index.popular.has(jsStem[1])) {
      const stemHit = index.names.find(item => item.lower === jsStem[1])
      if (stemHit && !skipLookalike(ecosystem, trimmed, stemHit.raw, 'separator', index)) {
        return makeHit(ecosystem, trimmed, stemHit.raw, 'separator', 0)
      }
    }
    for (const key of typesKeys(trimmed)) {
      const hit = index.byTypesKey.get(key)?.find(item => item.lower !== lower)
        ?? (index.popular.has(key) ? index.names.find(item => item.lower === key) : undefined)
      if (hit && hit.lower !== lower && !skipLookalike(ecosystem, trimmed, hit.raw, 'scope', index)) {
        return makeHit(ecosystem, trimmed, hit.raw, 'scope', 0)
      }
    }
    const typesHit = firstDifferent(index.byTypesKey.get(lower), lower)
    if (typesHit && !skipLookalike(ecosystem, trimmed, typesHit.raw, 'scope', index)) {
      return makeHit(ecosystem, trimmed, typesHit.raw, 'scope', 0)
    }
  }

  if (skeleton.length >= 4) {
    const glyphHit = firstDifferent(index.bySkeleton.get(skeleton), lower)
    if (
      glyphHit
      && glyphHit.skeleton === skeleton
      && glyphHit.lower !== lower
      && !skipLookalike(ecosystem, trimmed, glyphHit.raw, 'homoglyph', index)
    ) {
      return makeHit(ecosystem, trimmed, glyphHit.raw, 'homoglyph', 0)
    }
  }

  const target = compareTarget(ecosystem, trimmed)
  if (target.length < 5) return null

  const seen = new Set<IndexedName>()
  const matches: { item: IndexedName; distance: number; other: string }[] = []
  for (const variant of deleteVariants(target, 2)) {
    const bucket = index.byDelete.get(variant)
    if (!bucket) continue
    for (const item of bucket) {
      if (seen.has(item)) continue
      seen.add(item)
      const other = ecosystem === 'pypi' ? item.pep503 : item.lower
      const allowed = maxDistanceFor(target, other)
      if (Math.abs(target.length - other.length) > allowed) continue
      const distance = damerauLevenshtein(target, other, allowed)
      if (distance < 1 || distance > allowed) continue
      matches.push({ item, distance, other })
    }
  }
  matches.sort((a, b) => a.distance - b.distance || a.other.length - b.other.length)
  for (const match of matches) {
    if (skipLookalike(ecosystem, trimmed, match.item.raw, 'edit-distance', index)) continue
    return makeHit(ecosystem, trimmed, match.item.raw, 'edit-distance', match.distance)
  }
  return null
}

function hasRiskSignal(findings: SupplyFinding[]): boolean {
  return findings.some(finding =>
    RISK_RULES.has(finding.ruleId)
    || finding.severity === 'high'
    || finding.severity === 'critical',
  )
}

function reasonText(hit: TyposquatHit): { en: string; zhTW: string } {
  switch (hit.reason) {
    case 'separator':
      return {
        en: `${hit.name} swaps -, _, or . compared with popular package ${hit.popular}.`,
        zhTW: `${hit.name} 與熱門套件 ${hit.popular} 只差在 -、_、. 的寫法。`,
      }
    case 'normalization':
      return {
        en: `${hit.name} normalizes to the same PEP 503 name as popular package ${hit.popular}, but is not that package.`,
        zhTW: `${hit.name} 依 PEP 503 正規化後與熱門套件 ${hit.popular} 相同，但並不是該套件。`,
      }
    case 'scope':
      return {
        en: `${hit.name} looks like a scope or @types rewrite of popular package ${hit.popular}.`,
        zhTW: `${hit.name} 看起來是熱門套件 ${hit.popular} 的 scope 或 @types 改寫。`,
      }
    case 'homoglyph':
      return {
        en: `${hit.name} uses look-alike characters compared with popular package ${hit.popular}.`,
        zhTW: `${hit.name} 與熱門套件 ${hit.popular} 使用了易混字元。`,
      }
    default:
      return {
        en: `${hit.name} is within edit distance ${hit.distance} of popular package ${hit.popular}.`,
        zhTW: `${hit.name} 與熱門套件 ${hit.popular} 的編輯距離是 ${hit.distance}。`,
      }
  }
}

function withSiblingNote(hit: TyposquatHit, text: { en: string; zhTW: string }): { en: string; zhTW: string } {
  if (!hit.sibling) return text
  return {
    en: `${text.en} This may be an unrelated sibling package.`,
    zhTW: `${text.zhTW} 這也可能是不相關的兄弟套件。`,
  }
}

function hasLifecycleSignal(findings: SupplyFinding[]): boolean {
  return findings.some(finding =>
    finding.ruleId === 'supply-package-lifecycle'
    || finding.ruleId === 'supply-install-hooks'
    || finding.ruleId === 'supply-package-setup-py',
  )
}

export function typosquatSeverity(otherFindings: SupplyFinding[], hit?: Pick<TyposquatHit, 'sibling'> | null): Severity {
  if (hit?.sibling) return hasLifecycleSignal(otherFindings) ? 'medium' : 'low'
  return hasRiskSignal(otherFindings) ? 'high' : 'medium'
}

/** Build a finding for a look-alike name, or null when the check does not fire. */
export function typosquatFinding(
  ecosystem: PackageEcosystem,
  name: string,
  report: Pick<SupplyReport, 'items' | 'findings'>,
  extraFindings: SupplyFinding[] = [],
): SupplyFinding | null {
  const hit = findTyposquat(ecosystem, name)
  if (!hit) return null
  const text = withSiblingNote(hit, reasonText(hit))
  const item = report.items[0]
  const files = report.items.flatMap(entry => entry.files)
  const file = files.find(entry => entry === 'package.json' || entry.endsWith('/package.json'))
    ?? files[0]
    ?? item?.path
    ?? 'package.json'
  return {
    ruleId: 'supply-package-typosquat',
    severity: typosquatSeverity([...report.findings, ...extraFindings], hit),
    source: 'ultraprobe',
    title: { en: 'Package name looks like a popular package', zhTW: '套件名稱近似熱門套件' },
    description: {
      en: `${text.en} UltraProbe compared the name with a bundled offline list and did not query a registry for this check.`,
      zhTW: `${text.zhTW} UltraProbe 用內建離線清單比對名稱，這項檢查不會查 registry。`,
    },
    evidence: { file, line: 1, snippet: `${hit.name} ~ ${hit.popular} (${hit.reason})` },
    itemId: item?.id ?? 'directory:.',
  }
}

/** Test helper: drop the in-memory index so a later load re-reads the data file. */
export function resetTyposquatCache(): void {
  cached = null
}
