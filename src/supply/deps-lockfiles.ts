/**
 * ultraprobe — parse pnpm, yarn, uv, and Poetry lockfiles for --deps.
 * Small line-oriented readers. Never fetches, never throws on bad input.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { basename } from 'node:path'
import type { DeclaredDep, DepEcosystem, DepSkipKind } from './deps-manifest.js'

export const MAX_LOCKFILE_BYTES = 8_000_000
export const MAX_LOCKFILE_LINES = 250_000
export const LOCKFILE_OVERSIZED_MARK = '# ultraprobe:oversized-lockfile\n'

const EXACT_NPM = /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9._-]+)?$/
const EXACT_PYPI = /^[A-Za-z0-9._+-]+$/
const NPM_REGISTRY_HOST = /(?:^|\.)((?:registry\.)?npmjs\.(?:org|com)|registry\.yarnpkg\.com)$/i

export function isCappedLockfilePath(rel: string): boolean {
  const base = basename(rel.replace(/\\/g, '/')).toLowerCase()
  return base === 'package-lock.json'
    || base === 'npm-shrinkwrap.json'
    || base === 'pnpm-lock.yaml'
    || base === 'yarn.lock'
    || base === 'uv.lock'
    || base === 'poetry.lock'
}

function skipLockfile(
  file: string,
  ecosystem: DepEcosystem,
  reason: string,
): DeclaredDep[] {
  const name = basename(file.replace(/\\/g, '/'))
  return [{
    ecosystem,
    name,
    spec: reason,
    skip: 'lockfile',
    skipReason: reason,
    file,
  }]
}

function countLines(text: string): number {
  let lines = 1
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) {
      lines++
      if (lines > MAX_LOCKFILE_LINES) return lines
    }
  }
  return lines
}

export function lockfileLimitReason(text: string): string | null {
  if (text === LOCKFILE_OVERSIZED_MARK || text.length > MAX_LOCKFILE_BYTES) {
    return `lockfile exceeds size cap (${MAX_LOCKFILE_BYTES} bytes)`
  }
  if (countLines(text) > MAX_LOCKFILE_LINES) {
    return `lockfile exceeds line cap (${MAX_LOCKFILE_LINES} lines)`
  }
  return null
}

function addDep(out: DeclaredDep[], dep: DeclaredDep): void {
  if (!dep.name) return
  out.push(dep)
}

function unquote(value: string): string {
  const trimmed = value.trim()
  if (trimmed.length >= 2) {
    const first = trimmed[0]
    const last = trimmed[trimmed.length - 1]
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return trimmed.slice(1, -1)
    }
  }
  return trimmed
}

function stripComment(line: string): string {
  let quote: '"' | "'" | null = null
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    if (quote) {
      if (ch === '\\' && quote === '"') {
        i++
        continue
      }
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      return line.slice(0, i).trimEnd()
    }
  }
  return line
}

function indentOf(line: string): number {
  let n = 0
  while (n < line.length && (line[n] === ' ' || line[n] === '\t')) n++
  return n
}

function hostOf(url: string): string | null {
  try {
    return new URL(url).hostname
  } catch {
    return null
  }
}

function isNpmRegistryUrl(url: string): boolean {
  const host = hostOf(url)
  return host !== null && NPM_REGISTRY_HOST.test(host)
}

function classifyNpmSource(spec: string): DepSkipKind | undefined {
  const value = spec.trim()
  if (value === '') return undefined
  const lower = value.toLowerCase()
  if (lower.startsWith('patch:') || lower.includes('@patch:') || lower.includes('patch_hash=')) return 'patch'
  if (lower.startsWith('workspace:')) return 'workspace'
  if (lower.startsWith('link:') || lower.startsWith('portal:')) return 'link'
  if (lower.startsWith('file:')) return 'file'
  if (
    lower.startsWith('git+')
    || lower.startsWith('git:')
    || lower.startsWith('github:')
    || lower.startsWith('gitlab:')
    || lower.startsWith('bitbucket:')
    || lower.startsWith('gist:')
    || lower.startsWith('git@')
    || lower.startsWith('github.com/')
    || lower.includes('github.com/')
  ) return 'git'
  if (lower.startsWith('http://') || lower.startsWith('https://')) {
    return isNpmRegistryUrl(value) ? undefined : 'url'
  }
  return undefined
}

function npmAliasTarget(spec: string): { name: string; version: string } | undefined {
  const value = spec.trim()
  if (!value.toLowerCase().startsWith('npm:')) return undefined
  const rest = value.slice(4)
  if (!rest) return undefined
  const split = splitNpmNameVersion(rest)
  if (!split) return undefined
  return { name: split.name, version: split.version }
}

function importerAlias(version: string | undefined): { name: string; version: string } | undefined {
  if (!version || EXACT_NPM.test(version) || classifyNpmSource(version)) return undefined
  const split = splitNpmNameVersion(version)
  if (!split?.version || !EXACT_NPM.test(split.version)) return undefined
  if (split.name === version) return undefined
  return { name: split.name, version: split.version }
}

function splitNpmNameVersion(key: string): { name: string; version: string } | null {
  let value = key.trim()
  if (!value) return null
  if (value.startsWith('/')) value = value.slice(1)
  const peer = value.indexOf('(')
  if (peer !== -1) value = value.slice(0, peer)
  if (value.startsWith('@')) {
    const slash = value.indexOf('/')
    if (slash === -1) return null
    const at = value.indexOf('@', slash)
    if (at === -1) return { name: value, version: '' }
    return { name: value.slice(0, at), version: value.slice(at + 1) }
  }
  const at = value.indexOf('@')
  if (at <= 0) return { name: value, version: '' }
  return { name: value.slice(0, at), version: value.slice(at + 1) }
}

function stripPeerSuffix(value: string): string {
  const peer = value.indexOf('(')
  if (peer <= 0) return value
  return value.slice(0, peer)
}

function pinnedNpm(version: string | undefined): string | undefined {
  if (!version) return undefined
  const bare = stripPeerSuffix(version)
  return EXACT_NPM.test(bare) ? bare : undefined
}

function pushNpm(
  out: DeclaredDep[],
  file: string,
  name: string,
  spec: string,
  version: string | undefined,
  skip: DepSkipKind | undefined,
): void {
  const bareSpec = stripPeerSuffix(spec)
  const bareVersion = version ? stripPeerSuffix(version) : undefined
  const aliasFromSpec = npmAliasTarget(bareSpec)
  const aliasFromVersion = bareVersion ? (npmAliasTarget(bareVersion) ?? importerAlias(bareVersion)) : undefined
  const alias = aliasFromSpec ?? aliasFromVersion
  const resolvedName = alias?.name ?? name
  const resolvedVersion = (aliasFromVersion?.version && EXACT_NPM.test(stripPeerSuffix(aliasFromVersion.version)) ? stripPeerSuffix(aliasFromVersion.version) : undefined)
    || (bareVersion && EXACT_NPM.test(bareVersion) ? bareVersion : undefined)
    || (aliasFromSpec?.version && EXACT_NPM.test(stripPeerSuffix(aliasFromSpec.version)) ? stripPeerSuffix(aliasFromSpec.version) : undefined)
    || bareVersion
    || aliasFromSpec?.version
  const sourceSkip = skip
    ?? classifyNpmSource(spec)
    ?? (resolvedVersion ? classifyNpmSource(resolvedVersion) : undefined)
  addDep(out, {
    ecosystem: 'npm',
    name: resolvedName,
    spec: resolvedVersion || spec,
    pinned: sourceSkip ? undefined : pinnedNpm(resolvedVersion),
    skip: sourceSkip,
    file,
  })
}

function readScalarAfter(line: string, key: string): string | undefined {
  const trimmed = line.trim()
  if (!trimmed.startsWith(`${key}:`)) return undefined
  return unquote(trimmed.slice(key.length + 1).trim())
}

function parseInlineMap(value: string): Record<string, string> {
  const out: Record<string, string> = {}
  const body = value.trim().replace(/^\{/, '').replace(/\}$/, '')
  let i = 0
  while (i < body.length) {
    while (i < body.length && (body[i] === ' ' || body[i] === ',')) i++
    if (i >= body.length) break
    const keyStart = i
    while (i < body.length && body[i] !== ':' && body[i] !== '=' && body[i] !== ',') i++
    const key = body.slice(keyStart, i).trim()
    if (body[i] !== ':' && body[i] !== '=') break
    i++
    while (i < body.length && body[i] === ' ') i++
    let raw = ''
    if (body[i] === '"' || body[i] === "'") {
      const quote = body[i]
      i++
      while (i < body.length && body[i] !== quote) {
        raw += body[i]
        i++
      }
      if (body[i] === quote) i++
    } else {
      const start = i
      while (i < body.length && body[i] !== ',') i++
      raw = body.slice(start, i).trim()
    }
    if (key) out[key] = raw
  }
  return out
}

function pnpmResolutionSkip(resolution: Record<string, string>, key: string): DepSkipKind | undefined {
  const fromKey = classifyNpmSource(key)
  if (fromKey) return fromKey
  if (resolution.type === 'git' || resolution.repo || resolution.commit) return 'git'
  const tarball = resolution.tarball
  if (tarball) {
    if (tarball.toLowerCase().includes('patch')) return 'patch'
    const skip = classifyNpmSource(tarball)
    if (skip) return skip
  }
  if (resolution.directory || resolution.path) return 'file'
  return undefined
}

function parsePnpmVersion(text: string): string | null {
  for (const raw of text.split(/\r?\n/)) {
    const line = stripComment(raw).trim()
    if (!line.toLowerCase().startsWith('lockfileversion:')) continue
    return unquote(line.slice('lockfileVersion:'.length).trim())
  }
  return null
}

function supportedPnpmVersion(version: string): boolean {
  const match = /^(\d+)(?:\.\d+)?$/.exec(version)
  if (!match) return false
  const major = Number(match[1])
  return major === 6 || major === 9
}

export function parsePnpmLock(file: string, text: string): DeclaredDep[] {
  try {
    const limit = lockfileLimitReason(text)
    if (limit) return skipLockfile(file, 'npm', limit)
    const version = parsePnpmVersion(text)
    if (version === null) return skipLockfile(file, 'npm', 'malformed pnpm lockfile')
    if (!supportedPnpmVersion(version)) {
      return skipLockfile(file, 'npm', `unsupported pnpm lockfile version ${version}`)
    }

    const out: DeclaredDep[] = []
    const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
    let section: 'importers' | 'packages' | 'other' = 'other'
    let importerDep: { name: string; specifier?: string; version?: string } | null = null
    let packageKey: string | null = null
    let packageResolution: Record<string, string> = {}
    let packageVersion: string | undefined

    const flushImporter = (): void => {
      if (!importerDep) return
      const spec = importerDep.specifier ?? importerDep.version ?? ''
      pushNpm(out, file, importerDep.name, spec, importerDep.version, classifyNpmSource(spec) ?? classifyNpmSource(importerDep.version ?? ''))
      importerDep = null
    }

    const flushPackage = (): void => {
      if (!packageKey) return
      const split = splitNpmNameVersion(packageKey)
      if (split) {
        const skip = pnpmResolutionSkip(packageResolution, packageKey)
          ?? classifyNpmSource(split.version)
        const versionPin = packageVersion ?? split.version
        pushNpm(out, file, split.name, split.version || packageKey, versionPin, skip)
      }
      packageKey = null
      packageResolution = {}
      packageVersion = undefined
    }

    for (const raw of lines) {
      const stripped = stripComment(raw)
      if (stripped.trim() === '') continue
      const indent = indentOf(stripped)
      const line = stripped.trim()

      if (indent === 0 && line.endsWith(':')) {
        flushImporter()
        flushPackage()
        const key = unquote(line.slice(0, -1))
        if (key === 'importers') section = 'importers'
        else if (key === 'packages') section = 'packages'
        else section = 'other'
        continue
      }

      if (section === 'packages' && indent <= 2 && line.endsWith(':')) {
        flushPackage()
        packageKey = unquote(line.slice(0, -1))
        continue
      }

      if (section === 'packages' && packageKey) {
        const resolution = readScalarAfter(line, 'resolution')
        if (resolution) {
          packageResolution = resolution.startsWith('{') ? parseInlineMap(resolution) : { tarball: resolution }
          continue
        }
        const versionField = readScalarAfter(line, 'version')
        if (versionField) packageVersion = versionField
        if (line.startsWith('resolution:') && line.includes('{')) {
          packageResolution = parseInlineMap(line.slice(line.indexOf('{')))
        }
        continue
      }

      if (section === 'importers') {
        if (indent >= 6 && indent < 8 && line.endsWith(':') && !line.startsWith('specifier:') && !line.startsWith('version:')) {
          flushImporter()
          importerDep = { name: unquote(line.slice(0, -1)) }
          continue
        }
        if (importerDep) {
          const specifier = readScalarAfter(line, 'specifier')
          if (specifier !== undefined) importerDep.specifier = specifier
          const depVersion = readScalarAfter(line, 'version')
          if (depVersion !== undefined) importerDep.version = depVersion
        }
      }
    }
    flushImporter()
    flushPackage()
    const patched = new Set(out.filter(dep => dep.skip === 'patch').map(dep => dep.name))
    if (patched.size > 0) {
      for (const dep of out) {
        if (!dep.skip && patched.has(dep.name)) {
          dep.skip = 'patch'
          dep.pinned = undefined
        }
      }
    }
    return out
  } catch {
    return skipLockfile(file, 'npm', 'malformed pnpm lockfile')
  }
}

function yarnClassicHeader(line: string): string[] | null {
  if (!line.endsWith(':')) return null
  const body = line.slice(0, -1)
  if (body.startsWith('#')) return null
  const parts: string[] = []
  let current = ''
  let quote: '"' | "'" | null = null
  for (let i = 0; i < body.length; i++) {
    const ch = body[i]
    if (quote) {
      if (ch === quote) quote = null
      else current += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === ',') {
      if (current.trim()) parts.push(current.trim())
      current = ''
      continue
    }
    current += ch
  }
  if (current.trim()) parts.push(current.trim())
  if (parts.length === 0) return null
  if (!parts.every(part => part.includes('@') && !part.startsWith('version') && part !== '__metadata')) return null
  return parts
}

function looksLikeYarnClassic(text: string): boolean {
  if (/^# yarn lockfile v1\b/m.test(text)) return true
  return /^\s*"?@?[^"\s]+@[^"\n]+"?:\s*$/m.test(text) && /^\s+version\s+"/m.test(text)
}

function looksLikeYarnBerry(text: string): boolean {
  return /(?:^|\n)__metadata:\s*(?:\n|$)/.test(text)
}

function parseYarnBerryVersion(text: string): number | null {
  const lines = text.split(/\r?\n/)
  let inMeta = false
  for (const raw of lines) {
    const line = stripComment(raw)
    if (line.trim() === '__metadata:') {
      inMeta = true
      continue
    }
    if (!inMeta) continue
    if (indentOf(line) === 0 && line.trim() !== '') break
    const version = readScalarAfter(line, 'version')
    if (version !== undefined) {
      const n = Number(version)
      return Number.isInteger(n) ? n : null
    }
  }
  return null
}

function parseBerryDescriptor(descriptor: string): { name: string; protocol: string; locator: string } | null {
  const value = unquote(descriptor)
  const split = splitNpmNameVersion(value)
  if (!split || !split.version) return null
  const protoAt = split.version.indexOf(':')
  if (protoAt === -1) return { name: split.name, protocol: 'npm', locator: split.version }
  return {
    name: split.name,
    protocol: split.version.slice(0, protoAt),
    locator: split.version.slice(protoAt + 1),
  }
}

function berryProtocolSkip(protocol: string): DepSkipKind | undefined {
  const lower = protocol.toLowerCase()
  if (lower === 'npm') return undefined
  if (lower === 'patch') return 'patch'
  if (lower === 'workspace') return 'workspace'
  if (lower === 'link' || lower === 'portal') return 'link'
  if (lower === 'file') return 'file'
  if (lower === 'git' || lower === 'github' || lower === 'gitlab' || lower === 'bitbucket') return 'git'
  if (lower === 'http' || lower === 'https') return 'url'
  return classifyNpmSource(`${protocol}:`)
}

function parseYarnBerry(file: string, text: string): DeclaredDep[] {
  const meta = parseYarnBerryVersion(text)
  if (meta === null) return skipLockfile(file, 'npm', 'malformed yarn lockfile')
  // Yarn 4.14+ writes metadata 9 and 10. Those bumps change install defaults, not entry shape.
  if (meta < 4 || meta > 10) {
    return skipLockfile(file, 'npm', `unsupported yarn lockfile metadata version ${meta}`)
  }

  const out: DeclaredDep[] = []
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  let current: { descriptors: string[]; version?: string; resolution?: string } | null = null

  const flush = (): void => {
    if (!current) return
    const resolution = current.resolution ?? current.descriptors[0] ?? ''
    const parsed = parseBerryDescriptor(resolution) ?? parseBerryDescriptor(current.descriptors[0] ?? '')
    if (parsed) {
      let name = parsed.name
      let version = current.version
      let skip = berryProtocolSkip(parsed.protocol)
      if (parsed.protocol === 'npm') {
        const alias = splitNpmNameVersion(parsed.locator)
        if (alias && alias.version && !EXACT_NPM.test(parsed.locator) && alias.name) {
          name = alias.name
          version = alias.version || version
          skip = classifyNpmSource(alias.version)
        } else if (EXACT_NPM.test(parsed.locator)) {
          version = parsed.locator
        } else {
          skip = classifyNpmSource(parsed.locator) ?? skip
          if (!version && EXACT_NPM.test(parsed.locator)) version = parsed.locator
        }
      } else if (parsed.protocol === 'http' || parsed.protocol === 'https') {
        skip = isNpmRegistryUrl(`${parsed.protocol}:${parsed.locator}`) ? undefined : 'url'
      }
      pushNpm(out, file, name, resolution, version, skip)
    }
    current = null
  }

  for (const raw of lines) {
    const stripped = stripComment(raw)
    if (stripped.trim() === '') continue
    const indent = indentOf(stripped)
    const line = stripped.trim()
    if (indent === 0 && line.endsWith(':')) {
      flush()
      const key = unquote(line.slice(0, -1))
      if (key === '__metadata') {
        current = null
        continue
      }
      current = { descriptors: key.split(',').map(part => unquote(part.trim())).filter(Boolean) }
      continue
    }
    if (!current) continue
    const version = readScalarAfter(line, 'version')
    if (version !== undefined) current.version = version
    const resolution = readScalarAfter(line, 'resolution')
    if (resolution !== undefined) current.resolution = resolution
  }
  flush()
  return out
}

function parseYarnClassic(file: string, text: string): DeclaredDep[] {
  const out: DeclaredDep[] = []
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  let current: { descriptors: string[]; version?: string; resolved?: string } | null = null

  const flush = (): void => {
    if (!current) return
    const descriptor = current.descriptors[0] ?? ''
    const split = splitNpmNameVersion(descriptor)
    if (split) {
      const alias = npmAliasTarget(split.version)
      const name = alias?.name ?? split.name
      const skip = classifyNpmSource(current.resolved ?? '') ?? classifyNpmSource(split.version)
      pushNpm(out, file, name, current.resolved ?? split.version, current.version, skip)
    }
    current = null
  }

  for (const raw of lines) {
    const stripped = stripComment(raw)
    if (stripped.trim() === '') continue
    if (indentOf(stripped) === 0) {
      const headers = yarnClassicHeader(stripped.trim())
      if (headers) {
        flush()
        current = { descriptors: headers }
        continue
      }
    }
    if (!current) continue
    const version = /^\s+version\s+"([^"]+)"\s*$/.exec(stripped) ?? /^\s+version\s+'([^']+)'\s*$/.exec(stripped)
    if (version) current.version = version[1]
    const resolved = /^\s+resolved\s+"([^"]+)"\s*$/.exec(stripped) ?? /^\s+resolved\s+'([^']+)'\s*$/.exec(stripped)
    if (resolved) current.resolved = resolved[1]
  }
  flush()
  return out
}

export function parseYarnLock(file: string, text: string): DeclaredDep[] {
  try {
    const limit = lockfileLimitReason(text)
    if (limit) return skipLockfile(file, 'npm', limit)
    if (looksLikeYarnBerry(text)) return parseYarnBerry(file, text)
    if (looksLikeYarnClassic(text)) return parseYarnClassic(file, text)
    return skipLockfile(file, 'npm', 'unsupported yarn lockfile format')
  } catch {
    return skipLockfile(file, 'npm', 'malformed yarn lockfile')
  }
}

function tomlString(line: string, key: string): string | undefined {
  const match = new RegExp(`^${key}\\s*=\\s*(?:"([^"]*)"|'([^']*)')\\s*$`).exec(line.trim())
  if (!match) return undefined
  return match[1] ?? match[2]
}

function tomlNumber(line: string, key: string): string | undefined {
  const match = new RegExp(`^${key}\\s*=\\s*([0-9]+(?:\\.[0-9]+)?)\\s*$`).exec(line.trim())
  return match?.[1]
}

function parseTomlInlineOrTableSource(block: string): Record<string, string> {
  const inline = /(?:^|\n)source\s*=\s*\{([^}]*)\}/.exec(block)
  if (inline) return parseInlineMap(`{${inline[1]}}`)
  const table = /(?:^|\n)\[package\.source\]([\s\S]*?)(?:\n\[|$)/.exec(block)
  if (!table) return {}
  const out: Record<string, string> = {}
  for (const raw of table[1].split(/\r?\n/)) {
    const line = stripComment(raw).trim()
    const type = tomlString(line, 'type')
    if (type) out.type = type
    const url = tomlString(line, 'url')
    if (url) out.url = url
    const git = tomlString(line, 'git')
    if (git) out.git = git
  }
  return out
}

function classifyPypiLockSource(source: Record<string, string>): DepSkipKind | undefined {
  if (source.git || source.type === 'git') return 'git'
  if (source.url && (source.type === 'url' || (!source.registry && !source.type))) return 'url'
  if (source.type === 'url') return 'url'
  if (source.path || source.directory || source.file || source.type === 'file' || source.type === 'directory') return 'file'
  if (source.editable || source.virtual || source.type === 'editable') return 'file'
  if (source.type === 'legacy' || source.registry) return undefined
  if (source.type && source.type !== 'legacy') {
    if (source.type === 'git') return 'git'
    return 'other'
  }
  return undefined
}

function parsePythonLockPackages(
  file: string,
  text: string,
  ecosystem: DepEcosystem,
): DeclaredDep[] {
  const out: DeclaredDep[] = []
  const chunks = text.replace(/^\uFEFF/, '').split(/^\[\[package\]\]\s*$/m)
  for (const chunk of chunks.slice(1)) {
    const block = chunk.split(/^\[(?!package\.)/m)[0] ?? chunk
    let name: string | undefined
    let version: string | undefined
    for (const raw of block.split(/\r?\n/)) {
      const line = stripComment(raw).trim()
      if (!name) name = tomlString(line, 'name')
      if (!version) version = tomlString(line, 'version')
    }
    if (!name) continue
    const source = parseTomlInlineOrTableSource(block)
    const skip = classifyPypiLockSource(source)
    addDep(out, {
      ecosystem,
      name,
      spec: version ?? name,
      pinned: skip ? undefined : (version && EXACT_PYPI.test(version) ? version : undefined),
      skip,
      file,
    })
  }
  return out
}

function readUvVersion(text: string): string | null {
  for (const raw of text.split(/\r?\n/)) {
    const line = stripComment(raw).trim()
    if (line.startsWith('[[')) break
    const version = tomlNumber(line, 'version') ?? tomlString(line, 'version')
    if (version) return version
  }
  return null
}

export function parseUvLock(file: string, text: string): DeclaredDep[] {
  try {
    const limit = lockfileLimitReason(text)
    if (limit) return skipLockfile(file, 'pypi', limit)
    const version = readUvVersion(text)
    if (version === null) return skipLockfile(file, 'pypi', 'malformed uv lockfile')
    if (version !== '1' && version !== '1.0') {
      return skipLockfile(file, 'pypi', `unsupported uv lockfile version ${version}`)
    }
    return parsePythonLockPackages(file, text, 'pypi')
  } catch {
    return skipLockfile(file, 'pypi', 'malformed uv lockfile')
  }
}

function readPoetryLockVersion(text: string): string | null {
  const meta = /(?:^|\n)\[metadata\]([\s\S]*?)(?:\n\[|$)/.exec(text)
  if (!meta) return null
  for (const raw of meta[1].split(/\r?\n/)) {
    const version = tomlString(stripComment(raw).trim(), 'lock-version')
    if (version) return version
  }
  return null
}

function supportedPoetryVersion(version: string): boolean {
  return /^1(?:\.\d+)?$/.test(version) || /^2(?:\.\d+)?$/.test(version)
}

export function parsePoetryLock(file: string, text: string): DeclaredDep[] {
  try {
    const limit = lockfileLimitReason(text)
    if (limit) return skipLockfile(file, 'pypi', limit)
    if (!/^\[\[package\]\]/m.test(text) && !/\[metadata\]/.test(text)) {
      return skipLockfile(file, 'pypi', 'malformed poetry lockfile')
    }
    const version = readPoetryLockVersion(text)
    if (version !== null && !supportedPoetryVersion(version)) {
      return skipLockfile(file, 'pypi', `unsupported poetry lockfile version ${version}`)
    }
    return parsePythonLockPackages(file, text, 'pypi')
  } catch {
    return skipLockfile(file, 'pypi', 'malformed poetry lockfile')
  }
}
