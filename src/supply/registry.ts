/**
 * ultraprobe — fetch npm / PyPI metadata and archives from the official
 * registries. HTTPS only, allowlisted hosts, integrity checked, never executed.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { createHash, timingSafeEqual } from 'node:crypto'
import { USER_AGENT } from '../version.js'
import { getPublicBytes, REDIRECT_STATUSES } from '../web/request.js'
import type { PackageSpec } from './package-spec.js'

export const REGISTRY_HOSTS = new Set([
  'registry.npmjs.org',
  'pypi.org',
  'files.pythonhosted.org',
])

const MAX_REDIRECTS = 5
const TIMEOUT_MS = 20_000

export interface RegistryResponse {
  status: number
  location?: string
  body: Buffer
}

export interface RegistryHttp {
  get(url: URL, timeoutMs: number): Promise<RegistryResponse>
}

export interface ResolvedPackage {
  ecosystem: PackageSpec['ecosystem']
  name: string
  version: string
  filename: string
  url: string
  algorithm: 'sha512' | 'sha256'
  expected: string
}

export interface IntegrityResult {
  algorithm: 'sha512' | 'sha256'
  expected: string
  actual: string
  ok: boolean
}

function assertAllowedUrl(url: URL): void {
  if (url.protocol !== 'https:') throw new Error(`Package download refused: ${url.protocol} is not HTTPS.`)
  if (url.username || url.password) throw new Error('Package download refused: URLs with credentials are not supported.')
  if (!REGISTRY_HOSTS.has(url.hostname)) {
    throw new Error(`Package download refused: host ${url.hostname} is not an official registry or CDN.`)
  }
}

export const defaultRegistryHttp: RegistryHttp = {
  async get(url, timeoutMs) {
    assertAllowedUrl(url)
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    try {
      const res = await getPublicBytes(url, {
        signal: controller.signal,
        headers: {
          'User-Agent': USER_AGENT,
          Accept: 'application/json, application/octet-stream, */*',
        },
        blocked: 'Package download blocked',
      })
      return { status: res.status, location: res.location, body: res.body }
    } catch (err) {
      if (controller.signal.aborted) throw new Error(`Timed out after ${timeoutMs}ms: ${url.href}`)
      throw err
    } finally {
      clearTimeout(timer)
    }
  },
}

async function fetchAllowed(http: RegistryHttp, start: URL, timeoutMs: number): Promise<RegistryResponse> {
  let current = start
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    assertAllowedUrl(current)
    const res = await http.get(current, timeoutMs)
    if (!REDIRECT_STATUSES.has(res.status)) return res
    if (!res.location) throw new Error(`Redirect with no Location from ${current.hostname}`)
    current = new URL(res.location, current.href)
  }
  throw new Error(`Too many redirects (> ${MAX_REDIRECTS})`)
}

function parseJson(body: Buffer, label: string): unknown {
  try {
    return JSON.parse(body.toString('utf8')) as unknown
  } catch {
    throw new Error(`Registry returned invalid JSON for ${label}`)
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null
}

function npmIntegrity(dist: Record<string, unknown>): { algorithm: 'sha512'; expected: string } {
  const integrity = typeof dist.integrity === 'string' ? dist.integrity : ''
  const parts = integrity.split(/\s+/).filter(Boolean)
  const sha512 = parts.find(part => part.startsWith('sha512-'))
  if (!sha512) throw new Error('npm registry metadata is missing dist.integrity sha512.')
  return { algorithm: 'sha512', expected: sha512.slice('sha512-'.length) }
}

async function resolveNpm(spec: PackageSpec, http: RegistryHttp): Promise<ResolvedPackage> {
  const encoded = encodeURIComponent(spec.name)
  const metaUrl = spec.version
    ? new URL(`https://registry.npmjs.org/${encoded}/${encodeURIComponent(spec.version)}`)
    : new URL(`https://registry.npmjs.org/${encoded}`)
  const res = await fetchAllowed(http, metaUrl, TIMEOUT_MS)
  if (res.status === 404) throw new Error(`npm package not found: ${spec.name}${spec.version ? `@${spec.version}` : ''}`)
  if (res.status !== 200) throw new Error(`npm registry returned HTTP ${res.status} for ${spec.name}`)
  const json = asRecord(parseJson(res.body, spec.name))
  if (!json) throw new Error(`npm registry returned an unexpected document for ${spec.name}`)

  let versionDoc = json
  let version = spec.version
  if (!spec.version) {
    const tags = asRecord(json['dist-tags'])
    const latest = tags && typeof tags.latest === 'string' ? tags.latest : undefined
    if (!latest) throw new Error(`npm package ${spec.name} has no latest dist-tag.`)
    version = latest
    const versions = asRecord(json.versions)
    const picked = versions ? asRecord(versions[latest]) : null
    if (!picked) throw new Error(`npm package ${spec.name} is missing version ${latest}.`)
    versionDoc = picked
  } else if (typeof json.version === 'string') {
    version = json.version
  }

  const dist = asRecord(versionDoc.dist)
  if (!dist || typeof dist.tarball !== 'string') {
    throw new Error(`npm package ${spec.name}@${version} has no tarball URL.`)
  }
  const tarball = new URL(dist.tarball)
  assertAllowedUrl(tarball)
  const { algorithm, expected } = npmIntegrity(dist)
  const filename = tarball.pathname.split('/').pop() || `${spec.name}-${version}.tgz`
  return {
    ecosystem: 'npm',
    name: spec.name,
    version: version ?? '',
    filename,
    url: tarball.href,
    algorithm,
    expected,
  }
}

function pypiFiles(doc: Record<string, unknown>): Array<Record<string, unknown>> {
  const urls = Array.isArray(doc.urls) ? doc.urls : []
  return urls.filter((item): item is Record<string, unknown> => asRecord(item) !== null)
}

function pickPypiFile(files: Array<Record<string, unknown>>): Record<string, unknown> {
  const named = (file: Record<string, unknown>) => typeof file.filename === 'string' ? file.filename.toLowerCase() : ''
  const sdistTar = files.find(file => file.packagetype === 'sdist' && named(file).endsWith('.tar.gz'))
  if (sdistTar) return sdistTar
  const sdistZip = files.find(file => file.packagetype === 'sdist' && named(file).endsWith('.zip'))
  if (sdistZip) return sdistZip
  const wheel = files.find(file => file.packagetype === 'bdist_wheel' && named(file).endsWith('.whl'))
  if (wheel) return wheel
  throw new Error('PyPI release has no .tar.gz sdist, .zip sdist, or wheel to scan.')
}

async function resolvePypi(spec: PackageSpec, http: RegistryHttp): Promise<ResolvedPackage> {
  const name = encodeURIComponent(spec.name)
  const metaUrl = spec.version
    ? new URL(`https://pypi.org/pypi/${name}/${encodeURIComponent(spec.version)}/json`)
    : new URL(`https://pypi.org/pypi/${name}/json`)
  const res = await fetchAllowed(http, metaUrl, TIMEOUT_MS)
  if (res.status === 404) throw new Error(`PyPI package not found: ${spec.name}${spec.version ? `==${spec.version}` : ''}`)
  if (res.status !== 200) throw new Error(`PyPI returned HTTP ${res.status} for ${spec.name}`)
  const json = asRecord(parseJson(res.body, spec.name))
  if (!json) throw new Error(`PyPI returned an unexpected document for ${spec.name}`)
  const info = asRecord(json.info)
  const version = spec.version ?? (info && typeof info.version === 'string' ? info.version : '')
  if (!version) throw new Error(`PyPI package ${spec.name} has no version.`)
  const file = pickPypiFile(pypiFiles(json))
  if (typeof file.url !== 'string' || typeof file.filename !== 'string') {
    throw new Error(`PyPI file metadata is incomplete for ${spec.name}==${version}`)
  }
  const fileUrl = new URL(file.url)
  assertAllowedUrl(fileUrl)
  const digests = asRecord(file.digests)
  const sha256 = digests && typeof digests.sha256 === 'string' ? digests.sha256 : ''
  if (!/^[a-f0-9]{64}$/i.test(sha256)) {
    throw new Error(`PyPI file ${file.filename} is missing a sha256 digest.`)
  }
  return {
    ecosystem: 'pypi',
    name: spec.name,
    version,
    filename: file.filename,
    url: fileUrl.href,
    algorithm: 'sha256',
    expected: sha256.toLowerCase(),
  }
}

export async function resolvePackage(spec: PackageSpec, http: RegistryHttp = defaultRegistryHttp): Promise<ResolvedPackage> {
  return spec.ecosystem === 'npm' ? resolveNpm(spec, http) : resolvePypi(spec, http)
}

export function hashArchive(archive: Buffer, algorithm: 'sha512' | 'sha256'): string {
  const digest = createHash(algorithm).update(archive).digest()
  return algorithm === 'sha512' ? digest.toString('base64') : digest.toString('hex')
}

export function verifyIntegrity(archive: Buffer, resolved: ResolvedPackage): IntegrityResult {
  const actual = hashArchive(archive, resolved.algorithm)
  const expectedBuf = Buffer.from(resolved.expected)
  const actualBuf = Buffer.from(actual)
  const ok = expectedBuf.length === actualBuf.length && timingSafeEqual(expectedBuf, actualBuf)
  return { algorithm: resolved.algorithm, expected: resolved.expected, actual, ok }
}

export async function downloadArchive(resolved: ResolvedPackage, http: RegistryHttp = defaultRegistryHttp): Promise<Buffer> {
  const res = await fetchAllowed(http, new URL(resolved.url), TIMEOUT_MS)
  if (res.status !== 200) throw new Error(`Archive download returned HTTP ${res.status} for ${resolved.filename}`)
  return res.body
}
