/**
 * ultraprobe — offline scan of committed package-manager config files.
 * Does not talk to a registry, run an install, or print secret values.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { statSync } from 'node:fs'
import { basename, dirname, isAbsolute, relative, resolve } from 'node:path'
import { VERSION } from '../version.js'
import type { Severity } from '../types.js'
import { aggregateVerdicts } from './aggregate.js'
import { oversizedFinding, redactSecrets } from './rules.js'
import { discoverPkgconfigFiles, isPkgconfigFile } from './pkgconfig-discover.js'
import { resolveCompareRefs, runGit } from './deps-git.js'
import { SEVERITY_RANK, type SupplyFinding, type SupplyItem, type SupplyReport } from './types.js'
import { HARD_FILE_BYTES, MAX_FILE_BYTES, type DiscoveredFile } from './discover.js'

export interface ScanPkgconfigOptions {
  cwd?: string
  base?: string
}

interface ConfigLine {
  line: number
  raw: string
  text: string
  key: string
  value: string
  section: string
}

const PYPI_HOST = /^(?:www\.)?(?:pypi\.org|pypi\.python\.org|files\.pythonhosted\.org)$/i
const ENV_REF = /^(?:\$\{[A-Za-z_][A-Za-z0-9_]*(?::-[^}]*)?\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)$/

function highest(findings: SupplyFinding[]): Severity | null {
  let best: Severity | null = null
  for (const f of findings) {
    if (!best || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity
  }
  return best
}

function finding(
  ruleId: string,
  severity: Severity,
  itemId: string,
  file: string,
  line: number,
  snippet: string,
  title: { en: string; zhTW: string },
  description: { en: string; zhTW: string },
): SupplyFinding {
  return {
    ruleId,
    severity,
    source: 'ultraprobe',
    title,
    description,
    evidence: { file, line, snippet: redactSecrets(snippet).slice(0, 200) },
    itemId,
  }
}

function fileKind(file: string): string {
  return basename(file.replace(/\\/g, '/')).toLowerCase()
}

function unquote(value: string): string {
  const trimmed = value.trim()
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1)
  }
  return trimmed
}

function stripComment(line: string, kind: string): string {
  let quote: '"' | "'" | null = null
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!
    if (quote) {
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#') return line.slice(0, i)
    if ((kind === '.npmrc' || kind === 'pip.conf' || kind === 'pip.ini' || kind === '.pypirc') && ch === ';') {
      return line.slice(0, i)
    }
  }
  return line
}

function isCommentOnly(raw: string): boolean {
  const trimmed = raw.trim()
  return trimmed === '' || trimmed.startsWith('#') || trimmed.startsWith(';')
}

function parseKeyValue(text: string): { key: string; value: string } | null {
  const trimmed = text.trim()
  if (!trimmed) return null
  const eq = trimmed.match(/^("[^"]+"|'[^']+'|[^\s=]+)\s*=\s*(.*)$/)
  if (eq) return { key: unquote(eq[1]!), value: unquote(eq[2]!) }
  const colon = trimmed.match(/^("[^"]+"|'[^']+'|[^\s:]+)\s*:\s*(.*)$/)
  if (colon) return { key: unquote(colon[1]!), value: unquote(colon[2]!) }
  const spaced = trimmed.match(/^("[^"]+"|'[^']+'|\S+)\s+(.+)$/)
  if (spaced) return { key: unquote(spaced[1]!), value: unquote(spaced[2]!) }
  return { key: unquote(trimmed), value: '' }
}

function sectionName(text: string): string | null {
  const trimmed = text.trim()
  const array = trimmed.match(/^\[\[([^\]]+)\]\]$/)
  if (array) return array[1]!.trim().toLowerCase()
  const table = trimmed.match(/^\[([^\]]+)\]$/)
  if (table) return table[1]!.trim().toLowerCase()
  return null
}

function inUvSection(kind: string, section: string): boolean {
  if (kind !== 'pyproject.toml') return true
  return section === 'tool.uv' || section.startsWith('tool.uv.')
}

function parseLines(file: string, text: string): ConfigLine[] {
  const kind = fileKind(file)
  const lines = text.split(/\r?\n/)
  const parsed: ConfigLine[] = []
  let section = ''
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!
    if (isCommentOnly(raw)) continue
    const stripped = stripComment(raw, kind).trim()
    if (!stripped) continue
    const sectionHit = sectionName(stripped)
    if (sectionHit !== null) {
      section = sectionHit
      continue
    }
    if (!inUvSection(kind, section)) continue
    const kv = parseKeyValue(stripped)
    if (!kv) continue
    parsed.push({
      line: i + 1,
      raw,
      text: stripped,
      key: kv.key,
      value: kv.value,
      section,
    })
  }
  return parsed
}

function isEnvRef(value: string): boolean {
  const trimmed = unquote(value).trim()
  if (trimmed === '') return true
  if (ENV_REF.test(trimmed)) return true
  if (/^\$\{[A-Za-z_][A-Za-z0-9_]*(?::-[^}]*)?\}$/.test(trimmed)) return true
  return false
}

function isLiteralSecret(value: string): boolean {
  const trimmed = unquote(value).trim()
  if (trimmed === '') return false
  if (isEnvRef(trimmed)) return false
  if (trimmed.includes('${') && /\$\{[A-Za-z_][A-Za-z0-9_]*\}/.test(trimmed) && !/[A-Za-z0-9+/=_-]{8,}/.test(trimmed.replace(/\$\{[^}]+\}/g, ''))) {
    return false
  }
  return true
}

function authKey(key: string, kind: string): boolean {
  const lower = key.toLowerCase()
  if (lower === '_authtoken' || lower.endsWith(':_authtoken')) return true
  if (lower === '_auth' || lower.endsWith(':_auth')) return true
  if (lower === 'npmauthtoken') return true
  if (lower === '_password' || lower.endsWith(':_password')) return true
  if (kind === '.pypirc' && lower === 'password') return true
  if ((kind === 'poetry.toml' || kind === 'uv.toml') && lower === 'password') return true
  return false
}

function maskAuthSnippet(key: string): string {
  if (key.includes(':')) return `${key}=[redacted]`
  if (/npmauthtoken/i.test(key)) return `${key}: [redacted]`
  if (/password/i.test(key)) return `${key} = [redacted]`
  return `${key}=[redacted]`
}

function urlsIn(value: string): string[] {
  const found: string[] = []
  const matches = value.match(/https?:\/\/[^\s"',\]]+/gi) ?? []
  for (const match of matches) found.push(match.replace(/[)\].,;]+$/, ''))
  if (found.length === 0 && /^https?:\/\//i.test(value.trim())) found.push(value.trim())
  return found
}

function isHttpUrl(url: string): boolean {
  return /^http:\/\//i.test(url.trim())
}

function hostOf(url: string): string | null {
  try {
    return new URL(url).hostname
  } catch {
    const match = url.match(/^https?:\/\/([^/:]+)/i)
    return match ? match[1]! : null
  }
}

function isPypiUrl(url: string): boolean {
  const host = hostOf(url)
  return host !== null && PYPI_HOST.test(host)
}

function isPrivateIndex(url: string): boolean {
  return /^https?:\/\//i.test(url) && !isPypiUrl(url)
}

function registryKey(key: string): boolean {
  const lower = key.toLowerCase()
  return lower === 'registry'
    || lower === 'index-url'
    || lower === 'index_url'
    || lower === 'npmregistryserver'
    || lower === 'url'
    || lower.endsWith(':registry')
}

function extraIndexKey(key: string): boolean {
  const lower = key.toLowerCase()
  return lower === 'extra-index-url' || lower === 'extra_index_url'
}

function certKey(key: string): boolean {
  const lower = key.toLowerCase()
  return lower === 'cert' || lower === 'cafile' || lower === 'ca-file'
}

function boolValue(value: string): string {
  return unquote(value).trim().toLowerCase()
}

function pathOutsideRepo(certPath: string, repoRoot: string): boolean {
  const trimmed = unquote(certPath).trim()
  if (trimmed === '' || isEnvRef(trimmed)) return false
  if (trimmed.startsWith('~')) return true
  const abs = isAbsolute(trimmed) ? resolve(trimmed) : resolve(repoRoot, trimmed)
  const root = resolve(repoRoot)
  const rel = relative(root, abs)
  return rel.startsWith('..') || isAbsolute(rel)
}

function collectIndexUrls(lines: ConfigLine[]): { index: string[]; extra: string[]; extraLine: ConfigLine | null } {
  const index: string[] = []
  const extra: string[] = []
  let extraLine: ConfigLine | null = null
  for (const line of lines) {
    if (line.key.toLowerCase() === 'index-url' || line.key.toLowerCase() === 'index_url') {
      index.push(...urlsIn(line.value))
    }
    if (extraIndexKey(line.key)) {
      extra.push(...urlsIn(line.value))
      extraLine = extraLine ?? line
    }
  }
  return { index, extra, extraLine }
}

function mixesPrivateAndPypi(index: string[], extra: string[]): boolean {
  if (extra.length === 0) return false
  const extraPypi = extra.some(isPypiUrl)
  const extraPrivate = extra.some(isPrivateIndex)
  const indexPrivate = index.some(isPrivateIndex)
  const indexPypiOrDefault = index.length === 0 || index.some(isPypiUrl)
  if (extraPypi && extraPrivate) return true
  if (extraPypi && indexPrivate) return true
  if (extraPrivate && indexPypiOrDefault) return true
  return false
}

/** Findings for one package-manager config file. Secret values are masked. */
export function findingsForPkgconfigText(
  itemId: string,
  file: string,
  text: string,
  repoRoot: string,
): SupplyFinding[] {
  const kind = fileKind(file)
  if (kind === 'pyproject.toml' && !/^\s*\[tool\.uv(?:\.|\])/m.test(text) && !/^\s*\[\[tool\.uv\./m.test(text)) {
    return []
  }
  const lines = parseLines(file, text)
  const findings: SupplyFinding[] = []

  for (const line of lines) {
    if (authKey(line.key, kind) && isLiteralSecret(line.value)) {
      findings.push(finding(
        'supply-pkgconfig-auth-token',
        'critical',
        itemId,
        file,
        line.line,
        maskAuthSnippet(line.key),
        { en: 'Literal auth token in package-manager config', zhTW: '套件管理設定含明文驗證權杖' },
        {
          en: 'A committed package-manager config sets a literal auth token or password. Use an environment reference such as ${NPM_TOKEN}. The value is masked.',
          zhTW: '已提交的套件管理設定寫入明文權杖或密碼。請改用 ${NPM_TOKEN} 這類環境變數。報告會遮罩該值。',
        },
      ))
    }

    if (registryKey(line.key) || extraIndexKey(line.key)) {
      for (const url of urlsIn(line.value)) {
        if (!isHttpUrl(url)) continue
        findings.push(finding(
          'supply-pkgconfig-http-registry',
          'high',
          itemId,
          file,
          line.line,
          `${line.key}=${url}`,
          { en: 'Plain-HTTP package registry', zhTW: '套件 registry 使用明文 HTTP' },
          {
            en: 'The registry or index URL uses http://. Package downloads can be intercepted or replaced.',
            zhTW: 'registry 或 index 網址使用 http://，下載內容可能被攔截或替換。',
          },
        ))
      }
    }

    const keyLower = line.key.toLowerCase()
    if ((keyLower === 'strict-ssl' && boolValue(line.value) === 'false')
      || (keyLower === 'enablestrictssl' && boolValue(line.value) === 'false')) {
      findings.push(finding(
        'supply-pkgconfig-strict-ssl',
        'medium',
        itemId,
        file,
        line.line,
        `${line.key}=false`,
        { en: 'TLS verification disabled for the registry', zhTW: 'registry 關閉 TLS 驗證' },
        {
          en: 'strict-ssl or enableStrictSsl is false, so a forged registry certificate would be accepted.',
          zhTW: 'strict-ssl 或 enableStrictSsl 為 false，偽造的 registry 憑證也會被接受。',
        },
      ))
    }

    if (keyLower === 'trusted-host' && unquote(line.value).trim() !== '') {
      findings.push(finding(
        'supply-pkgconfig-trusted-host',
        'medium',
        itemId,
        file,
        line.line,
        `trusted-host=${unquote(line.value)}`,
        { en: 'pip trusted-host skips TLS checks', zhTW: 'pip trusted-host 略過 TLS 檢查' },
        {
          en: 'trusted-host disables certificate checks for that host.',
          zhTW: 'trusted-host 會關閉該主機的憑證檢查。',
        },
      ))
    }

    if (certKey(line.key) && pathOutsideRepo(line.value, repoRoot)) {
      findings.push(finding(
        'supply-pkgconfig-cert-outside',
        'medium',
        itemId,
        file,
        line.line,
        `${line.key}=[outside-repo]`,
        { en: 'CA or cert path points outside the repo', zhTW: 'CA 或憑證路徑指向儲存庫外' },
        {
          en: 'cert or cafile points outside the repository, so the trust store is not reviewable with the code.',
          zhTW: 'cert 或 cafile 指向儲存庫外，信任來源無法與程式碼一起審查。',
        },
      ))
    }

    if (keyLower === 'ignore-scripts' && boolValue(line.value) === 'false') {
      findings.push(finding(
        'supply-pkgconfig-ignore-scripts',
        'low',
        itemId,
        file,
        line.line,
        'ignore-scripts=false',
        { en: 'Install scripts are explicitly enabled', zhTW: '明確允許執行安裝腳本' },
        {
          en: 'ignore-scripts=false means npm or Yarn will run package install scripts.',
          zhTW: 'ignore-scripts=false 代表 npm 或 Yarn 會執行套件安裝腳本。',
        },
      ))
    }

    if (kind === '.yarnrc.yml' && keyLower === 'enablescripts' && boolValue(line.value) === 'true') {
      findings.push(finding(
        'supply-pkgconfig-enable-scripts',
        'low',
        itemId,
        file,
        line.line,
        'enableScripts: true',
        { en: 'Yarn Berry install scripts are enabled', zhTW: 'Yarn Berry 啟用安裝腳本' },
        {
          en: 'enableScripts: true means Yarn Berry will run package install scripts.',
          zhTW: 'enableScripts: true 代表 Yarn Berry 會執行套件安裝腳本。',
        },
      ))
    }
  }

  const indexes = collectIndexUrls(lines)
  if (indexes.extraLine && mixesPrivateAndPypi(indexes.index, indexes.extra)) {
    findings.push(finding(
      'supply-pkgconfig-extra-index',
      'medium',
      itemId,
      file,
      indexes.extraLine.line,
      'extra-index-url=[mixed-with-pypi]',
      { en: 'extra-index-url mixes a private index with PyPI', zhTW: 'extra-index-url 混用私有 index 與 PyPI' },
      {
        en: 'A private index and PyPI are both configured. pip may install a public package that shadows a private name.',
        zhTW: '同時設定私有 index 與 PyPI。pip 可能裝到公開套件，蓋過同名的私有套件。',
      },
    ))
  }

  return findings
}

function findingIdentity(hit: SupplyFinding): string {
  return `${hit.ruleId}\0${hit.evidence.file.replace(/\\/g, '/')}\0${hit.evidence.snippet.replace(/\s+/g, ' ').trim()}`
}

function reportPathFor(filePath: string): string {
  const posix = filePath.replace(/\\/g, '/')
  return basename(posix) || posix
}

function scanFiles(
  files: DiscoveredFile[],
  repoRoot: string,
  baseFiles: Map<string, string> | null,
): { items: SupplyItem[]; findings: SupplyFinding[] } {
  const items: SupplyItem[] = files.map(file => ({
    id: `pkgconfig:${file.path}`,
    kind: 'pkgconfig',
    path: file.path,
    files: [file.path],
  }))
  const findings: SupplyFinding[] = []
  for (const file of files) {
    const itemId = `pkgconfig:${file.path}`
    if (file.oversized || file.unscanned) findings.push(oversizedFinding(itemId, file.path, file.unscanned === true))
    if (file.unscanned) continue
    const current = findingsForPkgconfigText(itemId, file.path, file.text, repoRoot)
    if (!baseFiles) {
      findings.push(...current)
      continue
    }
    const baseText = baseFiles.get(file.path.replace(/\\/g, '/'))
    const previous = new Set(
      (baseText === undefined ? [] : findingsForPkgconfigText(itemId, file.path, baseText, repoRoot)).map(findingIdentity),
    )
    for (const hit of current) {
      if (!previous.has(findingIdentity(hit))) findings.push(hit)
    }
  }
  return { items, findings }
}

function buildPkgconfigReport(
  inputPath: string,
  files: DiscoveredFile[],
  repoRoot: string,
  baseFiles: Map<string, string> | null,
  pkgconfig: SupplyReport['pkgconfig'],
): SupplyReport {
  const { items, findings } = scanFiles(files, repoRoot, baseFiles)
  const verdicts = aggregateVerdicts(items, findings, [])
  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: { path: inputPath },
    pkgconfig,
    items,
    findings,
    sources: [{ source: 'ultraprobe', status: 'ran', version: VERSION }],
    verdicts,
    summary: {
      items: items.length,
      findings: findings.length,
      dangerous: verdicts.filter(v => v.verdict === 'dangerous').length,
      highest: highest(findings),
    },
  }
}

function gitCwdFor(inputPath: string): string {
  const abs = resolve(inputPath)
  try {
    return statSync(abs).isDirectory() ? abs : dirname(abs)
  } catch {
    return abs
  }
}

function repoRootFor(inputPath: string): string {
  return gitCwdFor(inputPath)
}

function listRefPkgconfigFiles(cwd: string, ref: string): string[] {
  const result = runGit(cwd, ['ls-tree', '-r', '--name-only', '-z', '--end-of-options', ref])
  if (result.code !== 0) {
    throw new Error(`Cannot list files at ${ref}: ${result.stderr.trim() || 'git ls-tree failed'}`)
  }
  return result.stdout.split('\0').filter(path => path !== '' && isPkgconfigFile(path)).sort()
}

function readRefFile(cwd: string, ref: string, rel: string): string | undefined {
  const posix = rel.replace(/\\/g, '/')
  const shown = runGit(cwd, ['show', '--end-of-options', `${ref}:./${posix}`])
  if (shown.code !== 0) return undefined
  return shown.stdout
}

function readBaseFiles(cwd: string, ref: string, wanted: Set<string> | null): Map<string, string> {
  const files = new Map<string, string>()
  for (const rel of listRefPkgconfigFiles(cwd, ref)) {
    if (wanted && !wanted.has(rel) && !wanted.has(rel.replace(/\\/g, '/'))) continue
    const text = readRefFile(cwd, ref, rel)
    if (text === undefined) continue
    files.set(rel.replace(/\\/g, '/'), text)
  }
  return files
}

/** Scan proposed package-manager config text. When `baseText` is set, only new findings are reported. */
export function scanPkgconfigContent(filePath: string, text: string, repoRoot: string, baseText?: string): SupplyReport {
  const reportPath = reportPathFor(filePath)
  const bytes = Buffer.byteLength(text, 'utf8')
  if (bytes > HARD_FILE_BYTES) {
    return buildPkgconfigReport(filePath, [{
      path: reportPath,
      abs: filePath,
      text: '',
      oversized: true,
      unscanned: true,
    }], repoRoot, null, { files: 1 })
  }
  const file: DiscoveredFile = {
    path: reportPath,
    abs: filePath,
    text,
    oversized: bytes > MAX_FILE_BYTES,
  }
  const baseFiles = baseText === undefined ? null : new Map([[reportPath, baseText]])
  return buildPkgconfigReport(filePath, [file], repoRoot, baseFiles, { files: 1 })
}

/** Scan committed package-manager config files. Offline and deterministic. */
export function scanPkgconfig(inputPath: string, options: ScanPkgconfigOptions = {}): SupplyReport {
  const discovery = discoverPkgconfigFiles(inputPath)
  const repoRoot = repoRootFor(inputPath)
  let baseFiles: Map<string, string> | null = null
  let pkgconfig: SupplyReport['pkgconfig'] = { files: discovery.files.length }

  if (options.base !== undefined) {
    const cwd = options.cwd ?? gitCwdFor(inputPath)
    const refs = resolveCompareRefs(cwd, options.base, '--pkgconfig --base')
    const wanted = new Set(discovery.files.map(file => file.path.replace(/\\/g, '/')))
    const abs = resolve(inputPath)
    const single = statSync(abs).isFile()
    baseFiles = readBaseFiles(cwd, refs.baseRef, single ? wanted : null)
    pkgconfig = { files: discovery.files.length, base: refs.baseRef, compare: refs.compareLabel }
  }

  return buildPkgconfigReport(inputPath, discovery.files, repoRoot, baseFiles, pkgconfig)
}
