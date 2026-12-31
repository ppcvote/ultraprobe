/**
 * ultraprobe — offline scan of pre-commit configuration supply-chain risks.
 * Does not resolve tags, call the network, or execute hooks.
 *
 * Reuses:
 * - supply-download-exec / supply-base64-shell / supply-download-then-run / supply-obfuscation
 *   tests from src/supply/rules.ts
 * - findTyposquat from src/supply/typosquat.ts
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { statSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { VERSION } from '../version.js'
import type { Severity } from '../types.js'
import { aggregateVerdicts } from './aggregate.js'
import { oversizedFinding, SUPPLY_RULES } from './rules.js'
import { discoverPrecommitFiles, isPrecommitFile, isPrecommitHooksFile } from './precommit-discover.js'
import {
  parsePrecommitYaml,
  yamlMap,
  yamlString,
  type YamlNode,
} from './precommit-yaml.js'
import { resolveCompareRefs, runGit } from './deps-git.js'
import { findTyposquat, typosquatSeverity, type PackageEcosystem } from './typosquat.js'
import { SEVERITY_RANK, type SupplyFinding, type SupplyItem, type SupplyReport } from './types.js'
import { HARD_FILE_BYTES, MAX_FILE_BYTES, type DiscoveredFile } from './discover.js'

const FULL_SHA = /^[0-9a-f]{40}$/i
const BRANCH_REV = /^(?:refs\/heads\/)?(?:main|master|head)$/i
const FROZEN_COMMENT = /^frozen:\s*\S+/i
const DOWNLOAD_RULE_IDS = [
  'supply-download-exec',
  'supply-base64-shell',
  'supply-download-then-run',
  'supply-obfuscation',
] as const

export interface ScanPrecommitOptions {
  cwd?: string
  base?: string
}

interface HookRef {
  language: string | null
  entry: string | null
  entryLine: number
  entrySnippet: string
  deps: Array<{ spec: string; line: number; snippet: string }>
}

interface RepoRef {
  repo: string
  repoLine: number
  repoSnippet: string
  rev: string | null
  revLine: number
  revComment: string | null
  revSnippet: string
  hooks: HookRef[]
}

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
    evidence: { file, line, snippet },
    itemId,
  }
}

function snippetOf(text: string, line: number, fallback: string): string {
  const raw = text.replace(/^\uFEFF/, '').split(/\r?\n/)[line - 1]
  const trimmed = (raw ?? fallback).trim()
  return trimmed.length > 200 ? trimmed.slice(0, 197) + '...' : trimmed
}

function nodeList(node: YamlNode | undefined): YamlNode[] {
  if (!node) return []
  if (Array.isArray(node.value)) return node.value
  return [node]
}

function readHooks(hooksNode: YamlNode | undefined, text: string): HookRef[] {
  const hooks: HookRef[] = []
  for (const item of nodeList(hooksNode)) {
    const map = yamlMap(item)
    if (!map) continue
    const language = yamlString(map.language)
    const entry = yamlString(map.entry)
    const entryLine = map.entry?.line ?? item.line
    const deps: HookRef['deps'] = []
    for (const dep of nodeList(map.additional_dependencies)) {
      const spec = yamlString(dep)
      if (!spec) continue
      deps.push({
        spec,
        line: dep.line,
        snippet: snippetOf(text, dep.line, spec),
      })
    }
    hooks.push({
      language,
      entry,
      entryLine,
      entrySnippet: snippetOf(text, entryLine, entry ?? ''),
      deps,
    })
  }
  return hooks
}

function readRepos(root: YamlNode, text: string): RepoRef[] {
  const map = yamlMap(root)
  if (!map) return []
  const repos: RepoRef[] = []
  for (const item of nodeList(map.repos)) {
    const repoMap = yamlMap(item)
    if (!repoMap) continue
    const repo = yamlString(repoMap.repo)
    if (!repo) continue
    const revNode = repoMap.rev
    repos.push({
      repo,
      repoLine: repoMap.repo?.line ?? item.line,
      repoSnippet: snippetOf(text, repoMap.repo?.line ?? item.line, `repo: ${repo}`),
      rev: yamlString(revNode),
      revLine: revNode?.line ?? repoMap.repo?.line ?? item.line,
      revComment: revNode?.comment ?? null,
      revSnippet: snippetOf(text, revNode?.line ?? repoMap.repo?.line ?? item.line, revNode ? `rev: ${yamlString(revNode)}` : `repo: ${repo}`),
      hooks: readHooks(repoMap.hooks, text),
    })
  }
  return repos
}

function readHookFile(root: YamlNode, text: string): HookRef[] {
  if (Array.isArray(root.value)) return readHooks(root, text)
  const map = yamlMap(root)
  if (map?.hooks) return readHooks(map.hooks, text)
  return []
}

function hostOf(repo: string): { host: string | null; http: boolean } {
  const trimmed = repo.trim()
  const http = /^http:\/\//i.test(trimmed)
  const url = trimmed.match(/^(?:https?|ssh|git):\/\/(?:[^@/]+@)?([^/:]+)/i)
  if (url) return { host: url[1]!.toLowerCase(), http }
  const scp = trimmed.match(/^(?:[^@]+@)?([^:]+):/)
  if (scp && !trimmed.includes('://')) return { host: scp[1]!.toLowerCase(), http: false }
  return { host: null, http }
}

function isGithubOrGitlab(host: string | null): boolean {
  if (!host) return false
  return host === 'github.com' || host === 'www.github.com' || host === 'gitlab.com' || host === 'www.gitlab.com'
}

function downloadHits(entry: string): boolean {
  for (const id of DOWNLOAD_RULE_IDS) {
    const rule = SUPPLY_RULES.find(item => item.id === id)
    if (rule && rule.test('hook.sh', entry).length > 0) return true
  }
  return false
}

function ecosystemFor(language: string | null): PackageEcosystem | null {
  if (!language) return null
  const lang = language.toLowerCase()
  if (lang === 'python' || lang === 'pygrep') return 'pypi'
  if (lang === 'node' || lang === 'nodejs') return 'npm'
  return null
}

function parseDependency(spec: string, ecosystem: PackageEcosystem): { name: string; pinned: boolean } {
  const trimmed = spec.trim()
  if (ecosystem === 'npm') {
    const scoped = trimmed.match(/^(@[^/@\s]+\/[^@\s]+)(?:@(.+))?$/)
    const plain = trimmed.match(/^([^@\s]+)(?:@(.+))?$/)
    const match = scoped ?? plain
    const name = match?.[1] ?? trimmed
    const version = match?.[2]
    const pinned = Boolean(version && !/^[\^~*<>=]|[xX*]|latest$/i.test(version) && !version.includes('||'))
    return { name, pinned }
  }
  const nameMatch = trimmed.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)/)
  const name = nameMatch?.[1] ?? trimmed
  const pinned = /==\s*[^\s,;]+/.test(trimmed) && !/[<>!~]=?/.test(trimmed.split('==')[0] ?? '')
  return { name, pinned }
}

function scanHooks(
  itemId: string,
  file: string,
  hooks: HookRef[],
  localRepo: boolean,
): SupplyFinding[] {
  const findings: SupplyFinding[] = []
  for (const hook of hooks) {
    const language = (hook.language ?? '').toLowerCase()
    if (localRepo && (language === 'system' || language === 'script') && hook.entry && downloadHits(hook.entry)) {
      findings.push(finding(
        'supply-precommit-download-exec',
        'high',
        itemId,
        file,
        hook.entryLine,
        hook.entrySnippet,
        { en: 'Local hook downloads and executes remote code', zhTW: '本機 hook 下載並執行遠端程式' },
        {
          en: 'This repo: local hook uses language system or script, and entry downloads and executes remote code. Detection reuses the supply-download-exec and supply-base64-shell rules.',
          zhTW: '這個 repo: local hook 使用 language system 或 script，且 entry 會下載並執行遠端程式。偵測沿用 supply-download-exec 與 supply-base64-shell 規則。',
        },
      ))
    }
    const ecosystem = ecosystemFor(hook.language)
    if (!ecosystem) continue
    for (const dep of hook.deps) {
      const parsed = parseDependency(dep.spec, ecosystem)
      if (!parsed.pinned) {
        findings.push(finding(
          'supply-precommit-unpinned-dep',
          'low',
          itemId,
          file,
          dep.line,
          dep.snippet,
          { en: 'Hook additional_dependencies entry is unpinned', zhTW: 'hook 的 additional_dependencies 未釘選版本' },
          {
            en: 'This language python or node hook lists an additional_dependencies name without an exact version pin.',
            zhTW: '這個 language python 或 node 的 hook 在 additional_dependencies 列出未精確釘選版本的名稱。',
          },
        ))
      }
      const hit = findTyposquat(ecosystem, parsed.name)
      if (hit) {
        findings.push(finding(
          'supply-package-typosquat',
          typosquatSeverity(findings, hit),
          itemId,
          file,
          dep.line,
          `${hit.name} ~ ${hit.popular} (${hit.reason})`,
          { en: 'Package name looks like a popular package', zhTW: '套件名稱近似熱門套件' },
          {
            en: `${hit.name} looks like popular package ${hit.popular}.${hit.sibling ? ' This may be an unrelated sibling package.' : ''} UltraProbe compared the name with a bundled offline list and did not query a registry for this check.`,
            zhTW: `${hit.name} 看起來像熱門套件 ${hit.popular}。${hit.sibling ? '這也可能是不相關的兄弟套件。' : ''}UltraProbe 用內建離線清單比對名稱，這項檢查不會查 registry。`,
          },
        ))
      }
    }
  }
  return findings
}

export function findingsForPrecommitText(itemId: string, file: string, text: string): SupplyFinding[] {
  const root = parsePrecommitYaml(text)
  const findings: SupplyFinding[] = []

  if (isPrecommitHooksFile(file)) {
    findings.push(...scanHooks(itemId, file, readHookFile(root, text), true))
    return findings
  }

  for (const repo of readRepos(root, text)) {
    const kind = repo.repo.trim().toLowerCase()
    if (kind === 'meta') continue
    if (kind === 'local') {
      findings.push(...scanHooks(itemId, file, repo.hooks, true))
      continue
    }

    const host = hostOf(repo.repo)
    if (host.http || !isGithubOrGitlab(host.host)) {
      findings.push(finding(
        'supply-precommit-repo-url',
        'medium',
        itemId,
        file,
        repo.repoLine,
        repo.repoSnippet,
        { en: 'Hook repository URL is not a GitHub or GitLab HTTPS URL', zhTW: 'hook 儲存庫網址不是 GitHub 或 GitLab 的 HTTPS 網址' },
        {
          en: 'This repo: URL is not an https GitHub or GitLab repository. Non-GitHub/GitLab hosts and http:// URLs are harder to trust.',
          zhTW: '這個 repo: 網址不是 https 的 GitHub 或 GitLab 儲存庫。非 GitHub/GitLab 主機與 http:// 網址較難信任。',
        },
      ))
    }

    if (repo.rev === null || repo.rev.trim() === '') {
      findings.push(finding(
        'supply-precommit-branch',
        'high',
        itemId,
        file,
        repo.repoLine,
        repo.repoSnippet,
        { en: 'Hook repository is missing a rev pin', zhTW: 'hook 儲存庫缺少 rev 釘選' },
        {
          en: 'This remote repo has no rev:. pre-commit will use the default branch, which can move. Pin a full 40-character commit SHA.',
          zhTW: '這個遠端 repo 沒有 rev:。pre-commit 會使用預設分支，分支可以移動。請改釘完整 40 字元 commit SHA。',
        },
      ))
    } else if (BRANCH_REV.test(repo.rev.trim())) {
      findings.push(finding(
        'supply-precommit-branch',
        'high',
        itemId,
        file,
        repo.revLine,
        repo.revSnippet,
        { en: 'Hook repository is pinned to a mutable branch', zhTW: 'hook 儲存庫釘在可移動的分支' },
        {
          en: 'This rev: points at main, master, or HEAD. The branch can move to a different commit. Pin a full 40-character commit SHA.',
          zhTW: '這個 rev: 指向 main、master 或 HEAD。分支可以移到別的 commit，請改釘完整 40 字元 commit SHA。',
        },
      ))
    } else if (FULL_SHA.test(repo.rev.trim())) {
      if (!repo.revComment || !FROZEN_COMMENT.test(repo.revComment)) {
        findings.push(finding(
          'supply-precommit-sha-comment',
          'low',
          itemId,
          file,
          repo.revLine,
          repo.revSnippet,
          { en: 'SHA pin is missing a frozen version comment', zhTW: 'SHA 釘選缺少 frozen 版本註解' },
          {
            en: 'This rev: is a full commit SHA, but the trailing comment is not a # frozen: vX marker from pre-commit autoupdate --freeze. The comment is informational.',
            zhTW: '這個 rev: 已是完整 commit SHA，但後方註解不是 pre-commit autoupdate --freeze 產生的 # frozen: vX。這則屬於說明性質。',
          },
        ))
      }
    } else {
      findings.push(finding(
        'supply-precommit-unpinned',
        'medium',
        itemId,
        file,
        repo.revLine,
        repo.revSnippet,
        { en: 'Hook repository is not pinned to a full commit SHA', zhTW: 'hook 儲存庫未釘選完整 commit SHA' },
        {
          en: 'This rev: names a mutable tag or branch instead of a full 40-character commit SHA. This scan does not resolve tags.',
          zhTW: '這個 rev: 使用可移動的 tag 或分支，而不是完整 40 字元 commit SHA。這次掃描不會把 tag 解析成 SHA。',
        },
      ))
    }

    findings.push(...scanHooks(itemId, file, repo.hooks, false))
  }
  return findings
}

function findingIdentity(hit: SupplyFinding): string {
  return `${hit.ruleId}\0${hit.evidence.file.replace(/\\/g, '/')}\0${hit.evidence.snippet.replace(/\s+/g, ' ').trim()}`
}

function reportPathFor(filePath: string): string {
  const posix = filePath.replace(/\\/g, '/')
  if (isPrecommitFile(posix)) return basename(posix) || posix
  return basename(posix) || filePath
}

function gitCwdFor(inputPath: string): string {
  const abs = resolve(inputPath)
  try {
    return statSync(abs).isDirectory() ? abs : dirname(abs)
  } catch {
    return abs
  }
}

function listRefPrecommitFiles(cwd: string, ref: string): string[] {
  const result = runGit(cwd, ['ls-tree', '-r', '--name-only', '-z', '--end-of-options', ref])
  if (result.code !== 0) {
    throw new Error(`Cannot list files at ${ref}: ${result.stderr.trim() || 'git ls-tree failed'}`)
  }
  return result.stdout.split('\0').filter(path => path !== '' && isPrecommitFile(path)).sort()
}

function readRefFile(cwd: string, ref: string, rel: string): string | undefined {
  const posix = rel.replace(/\\/g, '/')
  const shown = runGit(cwd, ['show', '--end-of-options', `${ref}:./${posix}`])
  if (shown.code !== 0) return undefined
  return shown.stdout
}

function readBaseFiles(cwd: string, ref: string, wanted: Set<string> | null): Map<string, string> {
  const files = new Map<string, string>()
  for (const rel of listRefPrecommitFiles(cwd, ref)) {
    if (wanted && !wanted.has(rel) && !wanted.has(rel.replace(/\\/g, '/'))) continue
    const text = readRefFile(cwd, ref, rel)
    if (text === undefined) continue
    files.set(rel.replace(/\\/g, '/'), text)
  }
  return files
}

function scanFiles(
  files: DiscoveredFile[],
  baseFiles: Map<string, string> | null,
): { items: SupplyItem[]; findings: SupplyFinding[] } {
  const items: SupplyItem[] = files.map(file => ({
    id: `precommit:${file.path}`,
    kind: 'precommit',
    path: file.path,
    files: [file.path],
  }))
  const findings: SupplyFinding[] = []
  for (const file of files) {
    const itemId = `precommit:${file.path}`
    if (file.oversized || file.unscanned) findings.push(oversizedFinding(itemId, file.path, file.unscanned === true))
    if (file.unscanned) continue
    const current = findingsForPrecommitText(itemId, file.path, file.text)
    if (!baseFiles) {
      findings.push(...current)
      continue
    }
    const baseText = baseFiles.get(file.path.replace(/\\/g, '/'))
    const previous = new Set(
      (baseText === undefined ? [] : findingsForPrecommitText(itemId, file.path, baseText)).map(findingIdentity),
    )
    for (const hit of current) {
      if (!previous.has(findingIdentity(hit))) findings.push(hit)
    }
  }
  return { items, findings }
}

function buildPrecommitReport(
  inputPath: string,
  files: DiscoveredFile[],
  baseFiles: Map<string, string> | null,
  precommit: SupplyReport['precommit'],
): SupplyReport {
  const { items, findings } = scanFiles(files, baseFiles)
  const verdicts = aggregateVerdicts(items, findings, [])
  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: { path: inputPath },
    precommit,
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

/** Scan proposed pre-commit config text. When `baseText` is set, only new findings are reported. */
export function scanPrecommitContent(filePath: string, text: string, baseText?: string): SupplyReport {
  const reportPath = reportPathFor(filePath)
  const bytes = Buffer.byteLength(text, 'utf8')
  if (bytes > HARD_FILE_BYTES) {
    return buildPrecommitReport(filePath, [{
      path: reportPath,
      abs: filePath,
      text: '',
      oversized: true,
      unscanned: true,
    }], null, { files: 1 })
  }
  const file: DiscoveredFile = {
    path: reportPath,
    abs: filePath,
    text,
    oversized: bytes > MAX_FILE_BYTES,
  }
  const baseFiles = baseText === undefined ? null : new Map([[reportPath, baseText]])
  return buildPrecommitReport(filePath, [file], baseFiles, { files: 1 })
}

/** Scan pre-commit config and hook definition files. Offline and deterministic. */
export function scanPrecommit(inputPath: string, options: ScanPrecommitOptions = {}): SupplyReport {
  const discovery = discoverPrecommitFiles(inputPath)
  let baseFiles: Map<string, string> | null = null
  let precommit: SupplyReport['precommit'] = { files: discovery.files.length }

  if (options.base !== undefined) {
    const cwd = options.cwd ?? gitCwdFor(inputPath)
    const refs = resolveCompareRefs(cwd, options.base, '--precommit --base')
    const wanted = new Set(discovery.files.map(file => file.path.replace(/\\/g, '/')))
    const abs = resolve(inputPath)
    const single = statSync(abs).isFile()
    baseFiles = readBaseFiles(cwd, refs.baseRef, single ? wanted : null)
    precommit = { files: discovery.files.length, base: refs.baseRef, compare: refs.compareLabel }
  }

  return buildPrecommitReport(inputPath, discovery.files, baseFiles, precommit)
}
