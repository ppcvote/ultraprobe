/**
 * ultraprobe — read npm / PyPI dependency manifests for a pre-install diff scan.
 * Parses package.json, lockfiles, requirements, and pyproject. Never fetches.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { basename } from 'node:path'
import {
  isCappedLockfilePath,
  lockfileLimitReason,
  parsePoetryLock,
  parsePnpmLock,
  parseUvLock,
  parseYarnLock,
} from './deps-lockfiles.js'

export type DepEcosystem = 'npm' | 'pypi'
export type DepSkipKind = 'git' | 'file' | 'url' | 'workspace' | 'link' | 'patch' | 'catalog' | 'lockfile' | 'other'

export interface DeclaredDep {
  ecosystem: DepEcosystem
  name: string
  spec: string
  /** Exact version from a lockfile or a pinned spec, when known. */
  pinned?: string
  skip?: DepSkipKind
  /** Clear skip text for unsupported, oversized, or malformed lockfiles. */
  skipReason?: string
  file: string
}

export {
  parsePnpmLock,
  parseYarnLock,
  parseUvLock,
  parsePoetryLock,
}

const SKIP_DIR_NAMES = new Set([
  '.git', 'node_modules', 'dist', 'coverage', '__pycache__', '.venv', 'venv', '.tox', '.mypy_cache',
])

export function isSkippedDir(name: string): boolean {
  return SKIP_DIR_NAMES.has(name)
}

export function isManifestPath(rel: string): boolean {
  const base = basename(rel.replace(/\\/g, '/'))
  if (
    base === 'package.json'
    || base === 'package-lock.json'
    || base === 'npm-shrinkwrap.json'
    || base === 'pyproject.toml'
    || base === 'pnpm-lock.yaml'
    || base === 'yarn.lock'
    || base === 'uv.lock'
    || base === 'poetry.lock'
  ) return true
  return /^requirements.*\.txt$/i.test(base)
}

export function depKey(dep: Pick<DeclaredDep, 'ecosystem' | 'name'>): string {
  return `${dep.ecosystem}:${dep.name.toLowerCase()}`
}

export function scanIdentity(dep: DeclaredDep): string {
  const version = dep.pinned ?? dep.spec
  return `${dep.ecosystem}:${dep.name.toLowerCase()}@${version}`
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null
}

const EXACT_NPM = /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9._-]+)?$/
const EXACT_PYPI = /^[A-Za-z0-9._+-]+$/

export function classifyNpmSpec(spec: string): { skip?: DepSkipKind; pinned?: string } {
  const value = spec.trim()
  if (value === '') return { skip: 'other' }
  const lower = value.toLowerCase()
  if (lower.startsWith('catalog:')) return { skip: 'catalog' }
  if (lower.startsWith('workspace:')) return { skip: 'workspace' }
  if (lower.startsWith('file:')) return { skip: 'file' }
  if (lower.startsWith('link:') || lower.startsWith('portal:')) return { skip: 'link' }
  if (lower.startsWith('patch:')) return { skip: 'patch' }
  if (
    lower.startsWith('git+')
    || lower.startsWith('git:')
    || lower.startsWith('github:')
    || lower.startsWith('gitlab:')
    || lower.startsWith('bitbucket:')
    || lower.startsWith('gist:')
    || lower.startsWith('git@')
  ) return { skip: 'git' }
  if (lower.startsWith('http://') || lower.startsWith('https://')) return { skip: 'url' }
  if (lower.startsWith('npm:')) {
    const rest = value.slice(4)
    const at = rest.startsWith('@') ? rest.indexOf('@', 1) : rest.lastIndexOf('@')
    const version = at > 0 ? rest.slice(at + 1) : ''
    if (version && EXACT_NPM.test(version)) return { pinned: version }
    return {}
  }
  if (EXACT_NPM.test(value)) return { pinned: value }
  return {}
}

export function classifyPypiSpec(spec: string): { skip?: DepSkipKind; pinned?: string; name?: string } {
  const value = spec.trim()
  if (value === '') return { skip: 'other' }
  const lower = value.toLowerCase()
  if (lower.startsWith('-e ') || lower.startsWith('--editable')) {
    const rest = value.replace(/^(?:-e|--editable)\s+/i, '')
    const inner = classifyPypiSpec(rest)
    return { skip: inner.skip ?? ( /git\+|github\.com|gitlab\.com/i.test(rest) ? 'git' : 'file') }
  }
  if (lower.includes('git+') || lower.startsWith('git:') || /(?:github|gitlab|bitbucket)\.com[/:]/i.test(value)) {
    return { skip: 'git' }
  }
  if (lower.startsWith('file:') || lower.includes(' @ file:')) return { skip: 'file' }
  if (/\s@\s*https?:\/\//i.test(value) || lower.startsWith('http://') || lower.startsWith('https://')) return { skip: 'url' }
  const at = value.split(/\s@\s/)
  const body = at.length === 2 ? at[0] : value
  const nameMatch = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(body)
  const name = nameMatch?.[1]
  const pinned = /===?\s*([A-Za-z0-9._+-]+)/.exec(value)
  if (pinned && EXACT_PYPI.test(pinned[1])) return { name, pinned: pinned[1] }
  return { name }
}

function addDep(out: DeclaredDep[], dep: DeclaredDep): void {
  if (!dep.name) return
  out.push(dep)
}

function parseNpmBlock(file: string, block: unknown, out: DeclaredDep[]): void {
  const rec = asRecord(block)
  if (!rec) return
  for (const [name, spec] of Object.entries(rec)) {
    if (typeof spec !== 'string') continue
    const classified = classifyNpmSpec(spec)
    addDep(out, {
      ecosystem: 'npm',
      name: npmAliasTarget(spec) ?? name,
      spec,
      pinned: classified.pinned,
      skip: classified.skip,
      file,
    })
  }
}

function npmAliasTarget(spec: string): string | undefined {
  const value = spec.trim()
  if (!value.toLowerCase().startsWith('npm:')) return undefined
  const rest = value.slice(4)
  if (!rest) return undefined
  const at = rest.startsWith('@') ? rest.indexOf('@', 1) : rest.lastIndexOf('@')
  const target = at > 0 ? rest.slice(0, at) : rest
  return target || undefined
}

export function parsePackageJson(file: string, text: string): DeclaredDep[] {
  let json: unknown
  try {
    json = JSON.parse(text) as unknown
  } catch {
    return []
  }
  const rec = asRecord(json)
  if (!rec) return []
  const out: DeclaredDep[] = []
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    parseNpmBlock(file, rec[field], out)
  }
  return out
}

function lockNameFromPath(pkgPath: string): string | null {
  const posix = pkgPath.replace(/\\/g, '/')
  if (!posix || posix === '') return null
  const marker = 'node_modules/'
  const idx = posix.lastIndexOf(marker)
  if (idx === -1) return posix
  return posix.slice(idx + marker.length)
}

function classifyLockResolved(resolved: string | undefined, link: boolean): DepSkipKind | undefined {
  if (link) return 'workspace'
  if (!resolved) return undefined
  const lower = resolved.toLowerCase()
  if (lower.startsWith('file:') || lower.startsWith('link:')) return 'file'
  if (lower.startsWith('git+') || lower.startsWith('git:') || lower.includes('github.com')) return 'git'
  if ((lower.startsWith('http://') || lower.startsWith('https://'))
    && !lower.includes('registry.npmjs.org')
    && !lower.includes('registry.npmjs.com')) {
    return 'url'
  }
  return undefined
}

function isNodeModulesLockPath(pkgPath: string): boolean {
  const posix = pkgPath.replace(/\\/g, '/')
  return posix === 'node_modules' || posix.startsWith('node_modules/') || posix.includes('/node_modules/')
}

function parseLockPackages(file: string, packages: Record<string, unknown>, out: DeclaredDep[]): void {
  for (const [pkgPath, meta] of Object.entries(packages)) {
    if (!pkgPath) continue
    const rec = asRecord(meta)
    if (!rec) continue
    const name = typeof rec.name === 'string' ? rec.name : lockNameFromPath(pkgPath)
    if (!name) continue
    const version = typeof rec.version === 'string' ? rec.version : undefined
    const resolved = typeof rec.resolved === 'string' ? rec.resolved : undefined
    // Workspace folders such as packages/app are local, even when the lockfile records a name.
    const skip = !isNodeModulesLockPath(pkgPath)
      ? 'workspace'
      : classifyLockResolved(resolved, rec.link === true)
    addDep(out, {
      ecosystem: 'npm',
      name,
      spec: version ?? resolved ?? '',
      pinned: skip ? undefined : version,
      skip,
      file,
    })
  }
}

function parseLockDependencies(file: string, deps: Record<string, unknown>, out: DeclaredDep[]): void {
  for (const [name, meta] of Object.entries(deps)) {
    const rec = asRecord(meta)
    if (!rec) continue
    const version = typeof rec.version === 'string' ? rec.version : undefined
    const resolved = typeof rec.resolved === 'string' ? rec.resolved : undefined
    const skip = classifyLockResolved(resolved, false)
    addDep(out, {
      ecosystem: 'npm',
      name,
      spec: version ?? '',
      pinned: skip ? undefined : version,
      skip,
      file,
    })
    const nested = asRecord(rec.dependencies)
    if (nested) parseLockDependencies(file, nested, out)
  }
}

export function parsePackageLock(file: string, text: string): DeclaredDep[] {
  const limit = lockfileLimitReason(text)
  if (limit) {
    return [{
      ecosystem: 'npm',
      name: basename(file.replace(/\\/g, '/')),
      spec: limit,
      skip: 'lockfile',
      skipReason: limit,
      file,
    }]
  }
  let json: unknown
  try {
    json = JSON.parse(text) as unknown
  } catch {
    return []
  }
  const rec = asRecord(json)
  if (!rec) return []
  const out: DeclaredDep[] = []
  const packages = asRecord(rec.packages)
  if (packages) parseLockPackages(file, packages, out)
  const deps = asRecord(rec.dependencies)
  if (deps) parseLockDependencies(file, deps, out)
  return out
}

function parseRequirementLine(file: string, raw: string, out: DeclaredDep[]): void {
  const line = raw.replace(/#.*$/, '').trim()
  if (!line) return
  if (line.startsWith('-r') || line.startsWith('--requirement') || line.startsWith('-c') || line.startsWith('--constraint')) return
  if (line.startsWith('-i') || line.startsWith('--index-url') || line.startsWith('--extra-index-url')) return
  if (line.startsWith('-f') || line.startsWith('--find-links') || line.startsWith('--trusted-host')) return
  if (line.startsWith('-')) {
    const classified = classifyPypiSpec(line)
    if (classified.skip) {
      addDep(out, { ecosystem: 'pypi', name: line, spec: line, skip: classified.skip, file })
    }
    return
  }
  const requirement = line.split(';')[0]?.trim() ?? line
  const classified = classifyPypiSpec(requirement)
  const name = classified.name
  if (!name) return
  addDep(out, {
    ecosystem: 'pypi',
    name,
    spec: line,
    pinned: classified.pinned,
    skip: classified.skip,
    file,
  })
}

export function parseRequirements(file: string, text: string): DeclaredDep[] {
  const out: DeclaredDep[] = []
  for (const raw of text.split(/\r?\n/)) parseRequirementLine(file, raw, out)
  return out
}

function quotedStrings(block: string): string[] {
  const out: string[] = []
  const re = /"([^"]*)"|'([^']*)'/g
  let match: RegExpExecArray | null
  while ((match = re.exec(block))) out.push(match[1] ?? match[2] ?? '')
  return out
}

function parsePep621Deps(file: string, text: string, out: DeclaredDep[]): void {
  const project = /\[project\]([\s\S]*?)(?:\n\[|$)/.exec(text)
  if (project) {
    const deps = /(?:^|\n)dependencies\s*=\s*\[([\s\S]*?)\]/.exec(project[1])
    if (deps) {
      for (const item of quotedStrings(deps[1])) parseRequirementLine(file, item, out)
    }
  }
  const optional = /\[project\.optional-dependencies\]([\s\S]*?)(?:\n\[|$)/.exec(text)
  if (optional) {
    const arrays = optional[1].matchAll(/=\s*\[([\s\S]*?)\]/g)
    for (const block of arrays) {
      for (const item of quotedStrings(block[1])) parseRequirementLine(file, item, out)
    }
  }
}

function parsePoetryDeps(file: string, text: string, out: DeclaredDep[]): void {
  const poetry = /\[tool\.poetry\.dependencies\]([\s\S]*?)(?:\n\[|$)/.exec(text)
  if (!poetry) return
  for (const raw of poetry[1].split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim()
    if (!line) continue
    const match = /^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/.exec(line)
    if (!match || match[1] === 'python') continue
    const name = match[1]
    const rhs = match[2].trim()
    if (rhs.startsWith('{')) {
      if (/\bgit\s*=/.test(rhs)) {
        addDep(out, { ecosystem: 'pypi', name, spec: rhs, skip: 'git', file })
        continue
      }
      if (/\bpath\s*=/.test(rhs)) {
        addDep(out, { ecosystem: 'pypi', name, spec: rhs, skip: 'file', file })
        continue
      }
      if (/\burl\s*=/.test(rhs)) {
        addDep(out, { ecosystem: 'pypi', name, spec: rhs, skip: 'url', file })
        continue
      }
      const version = /version\s*=\s*["']([^"']+)["']/.exec(rhs)
      const spec = version ? `${name}${version[1].startsWith('=') ? version[1] : `==${version[1].replace(/^[\^~]/, '')}`}` : name
      const classified = classifyPypiSpec(version ? `${name}${version[1]}` : name)
      addDep(out, {
        ecosystem: 'pypi',
        name,
        spec,
        pinned: classified.pinned ?? (version && EXACT_PYPI.test(version[1]) ? version[1] : undefined),
        file,
      })
      continue
    }
    const quoted = /^["']([^"']+)["']$/.exec(rhs)
    const version = quoted ? quoted[1] : rhs
    const classified = classifyPypiSpec(`${name}${version}`)
    const pinned = classified.pinned ?? (/^[0-9]/.test(version) && EXACT_PYPI.test(version) ? version : undefined)
    addDep(out, { ecosystem: 'pypi', name, spec: `${name}${version}`, pinned, skip: classified.skip, file })
  }
}

export function parsePyproject(file: string, text: string): DeclaredDep[] {
  const out: DeclaredDep[] = []
  parsePep621Deps(file, text, out)
  parsePoetryDeps(file, text, out)
  return out
}

export function parseManifest(file: string, text: string): DeclaredDep[] {
  const base = basename(file.replace(/\\/g, '/'))
  if (base === 'package.json') return parsePackageJson(file, text)
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') return parsePackageLock(file, text)
  if (base === 'pyproject.toml') return parsePyproject(file, text)
  if (/^requirements.*\.txt$/i.test(base)) return parseRequirements(file, text)
  if (base === 'pnpm-lock.yaml') return parsePnpmLock(file, text)
  if (base === 'yarn.lock') return parseYarnLock(file, text)
  if (base === 'uv.lock') return parseUvLock(file, text)
  if (base === 'poetry.lock') return parsePoetryLock(file, text)
  return []
}

function isNpmLockfile(file: string): boolean {
  return /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock)$/i.test(file.replace(/\\/g, '/'))
}

function isPypiLockfile(file: string): boolean {
  return /(?:^|\/)(?:uv\.lock|poetry\.lock)$/i.test(file.replace(/\\/g, '/'))
}

function isLockfile(file: string): boolean {
  return isNpmLockfile(file) || isPypiLockfile(file)
}

/**
 * Merge manifests so lockfile pins win over ranges for the same name.
 * Transitive lockfile packages stay in the inventory.
 */
export function mergeDeclaredDeps(deps: DeclaredDep[]): DeclaredDep[] {
  const lockedNames = new Set<string>()
  for (const dep of deps) {
    if (isLockfile(dep.file) && !dep.skip) lockedNames.add(depKey(dep))
  }

  const merged: DeclaredDep[] = []
  const seen = new Set<string>()
  for (const dep of deps) {
    if (!dep.skip && !isLockfile(dep.file) && lockedNames.has(depKey(dep))) {
      continue
    }
    const id = `${scanIdentity(dep)}:${dep.skip ?? ''}`
    if (seen.has(id)) continue
    seen.add(id)
    merged.push(dep)
  }
  return merged
}

export function collectDeclaredDeps(files: Map<string, string>): DeclaredDep[] {
  const parsed: DeclaredDep[] = []
  for (const [file, text] of files) {
    if (!isManifestPath(file)) continue
    parsed.push(...parseManifest(file, text))
  }
  return mergeDeclaredDeps(parsed)
}
