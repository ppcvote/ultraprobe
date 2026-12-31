/**
 * ultraprobe — offline scan of GitHub Actions workflow supply-chain and hardening risks.
 * Does not resolve tags, call the network, or execute workflow files.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { statSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { VERSION } from '../version.js'
import type { Severity } from '../types.js'
import { aggregateVerdicts } from './aggregate.js'
import { oversizedFinding } from './rules.js'
import { discoverWorkflowFiles, isActionManifest, isCompositeActionText, isWorkflowFile } from './workflows-discover.js'
import { resolveCompareRefs, runGit } from './deps-git.js'
import { SEVERITY_RANK, type SupplyFinding, type SupplyItem, type SupplyReport } from './types.js'
import { HARD_FILE_BYTES, MAX_FILE_BYTES, type DiscoveredFile } from './discover.js'
import { findingsForHardening, hardeningIdentity } from './workflows-harden.js'

const FULL_SHA = /^[0-9a-f]{40}$/i
const DIGEST = /@sha256:[0-9a-f]{64}$/i
const BRANCH_REF = /^(?:refs\/heads\/)?(?:main|master)$/i
const WRITE_SCOPE = /^(?:write|write-all)$/i
const SECRET_REF = /(?:\$\{\{\s*secrets\.|\bsecrets\.[A-Za-z_][A-Za-z0-9_]*|\bsecrets:\s*inherit\b)/

export interface UsesRef {
  line: number
  raw: string
  value: string
  comment: string | null
  jobId: string | null
}

export interface ScanWorkflowsOptions {
  cwd?: string
  base?: string
}

function highest(findings: SupplyFinding[]): Severity | null {
  let best: Severity | null = null
  for (const f of findings) {
    if (!best || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity
  }
  return best
}

function indentOf(line: string): number {
  let n = 0
  for (const ch of line) {
    if (ch === ' ') n++
    else if (ch === '\t') n += 2
    else break
  }
  return n
}

function stripQuotes(value: string): string {
  const trimmed = value.trim()
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1)
  }
  return trimmed
}

function splitValueAndComment(rest: string): { value: string; comment: string | null } {
  let quote: '"' | "'" | null = null
  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i]
    if (quote) {
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#' && (i === 0 || /\s/.test(rest[i - 1]!))) {
      const value = stripQuotes(rest.slice(0, i))
      const comment = rest.slice(i + 1).trim()
      return { value, comment: comment === '' ? null : comment }
    }
  }
  return { value: stripQuotes(rest), comment: null }
}

function isBlockScalarStart(trimmed: string): boolean {
  return /:\s*[|>][+-]?\s*(?:#.*)?$/.test(trimmed)
}

function addInlineTriggers(names: Set<string>, rest: string): void {
  if (rest.startsWith('{')) {
    for (const match of rest.matchAll(/([A-Za-z0-9_]+)\s*:/g)) names.add(match[1]!)
    return
  }
  for (const part of rest.replace(/^\[/, '').replace(/\]$/, '').split(',')) {
    const name = stripQuotes(part)
    if (name) names.add(name)
  }
}

function triggerNames(text: string): Set<string> {
  const names = new Set<string>()
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  let inOn = false
  let onIndent = 0
  let blockIndent: number | null = null

  for (const raw of lines) {
    if (blockIndent !== null) {
      if (raw.trim() === '' || indentOf(raw) > blockIndent) continue
      blockIndent = null
    }
    if (/^\s*(#|$)/.test(raw)) continue
    const indent = indentOf(raw)
    const trimmed = raw.trim()
    if (isBlockScalarStart(trimmed)) {
      blockIndent = indent
      continue
    }

    if (!inOn) {
      const onLine = trimmed.match(/^["']?on["']?\s*:\s*(.*)$/)
      if (!onLine || indent !== 0) continue
      inOn = true
      onIndent = indent
      const rest = onLine[1]!.replace(/#.*$/, '').trim()
      if (rest !== '') {
        addInlineTriggers(names, rest)
        inOn = false
      }
      continue
    }

    if (indent <= onIndent && trimmed !== '') {
      inOn = false
      const onLine = trimmed.match(/^["']?on["']?\s*:\s*(.*)$/)
      if (onLine && indent === 0) {
        inOn = true
        onIndent = indent
        const rest = onLine[1]!.replace(/#.*$/, '').trim()
        if (rest !== '') {
          addInlineTriggers(names, rest)
          inOn = false
        }
      }
      continue
    }
    const key = trimmed.match(/^([A-Za-z0-9_]+)\s*:/)
    if (key && indent > onIndent) names.add(key[1]!)
    else if (trimmed.startsWith('- ')) {
      const name = stripQuotes(trimmed.slice(2).replace(/#.*$/, ''))
      if (name) names.add(name)
    }
  }
  return names
}

function permissionWrites(block: string): boolean {
  if (/^\s*permissions:\s*write-all\s*(?:#.*)?$/im.test(block)) return true
  if (/^\s*permissions:\s*read-all\s*(?:#.*)?$/im.test(block)) return false
  const lines = block.split(/\r?\n/)
  let inPerms = false
  let permIndent = 0
  for (const raw of lines) {
    if (/^\s*(#|$)/.test(raw)) continue
    const indent = indentOf(raw)
    const trimmed = raw.trim()
    const start = trimmed.match(/^permissions:\s*(.*)$/)
    if (start) {
      const rest = start[1]!.replace(/#.*$/, '').trim()
      if (WRITE_SCOPE.test(rest)) return true
      inPerms = rest === ''
      permIndent = indent
      continue
    }
    if (!inPerms) continue
    if (indent <= permIndent && trimmed !== '') {
      inPerms = false
      continue
    }
    const entry = trimmed.match(/^([A-Za-z0-9_-]+):\s*(\S+)/)
    if (entry && WRITE_SCOPE.test(entry[2]!.replace(/#.*$/, ''))) return true
  }
  return false
}

interface JobSlice {
  id: string
  text: string
  writePermissions: boolean
  secrets: boolean
}

function splitJobs(text: string): { workflowWrite: boolean; jobs: JobSlice[]; preamble: string } {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  let jobsIndent: number | null = null
  let jobIndent: number | null = null
  let current: { id: string; lines: string[] } | null = null
  const jobs: JobSlice[] = []
  const preamble: string[] = []
  let blockIndent: number | null = null

  const flush = () => {
    if (!current) return
    const body = current.lines.join('\n')
    jobs.push({
      id: current.id,
      text: body,
      writePermissions: permissionWrites(body),
      secrets: SECRET_REF.test(body),
    })
    current = null
  }

  for (const raw of lines) {
    if (blockIndent !== null) {
      if (raw.trim() === '' || indentOf(raw) > blockIndent) {
        if (current) current.lines.push(raw)
        else preamble.push(raw)
        continue
      }
      blockIndent = null
    }
    const trimmed = raw.trim()
    const indent = indentOf(raw)
    if (trimmed !== '' && !trimmed.startsWith('#') && isBlockScalarStart(trimmed)) {
      blockIndent = indent
    }

    if (jobsIndent === null) {
      preamble.push(raw)
      if (/^jobs:\s*(?:#.*)?$/.test(trimmed) && indent === 0) jobsIndent = indent
      continue
    }

    if (trimmed !== '' && !trimmed.startsWith('#') && indent <= jobsIndent) {
      flush()
      jobsIndent = null
      preamble.push(raw)
      continue
    }

    const jobKey = trimmed.match(/^([A-Za-z0-9_-]+):\s*(?:#.*)?$/)
    if (jobKey && (jobIndent === null || indent === jobIndent) && indent > jobsIndent) {
      flush()
      jobIndent = indent
      current = { id: jobKey[1]!, lines: [raw] }
      continue
    }
    if (current) current.lines.push(raw)
  }
  flush()
  return { workflowWrite: permissionWrites(preamble.join('\n')), jobs, preamble: preamble.join('\n') }
}

function resolveUsesValue(
  value: string,
  comment: string | null,
  anchors: Map<string, { value: string; comment: string | null }>,
): { value: string; comment: string | null } {
  const defined = value.match(/^&([A-Za-z0-9_-]+)\s+(.+)$/)
  if (defined) {
    const resolved = { value: defined[2]!.trim(), comment }
    anchors.set(defined[1]!, resolved)
    return resolved
  }
  const alias = value.match(/^\*([A-Za-z0-9_-]+)$/)
  if (alias) {
    const anchored = anchors.get(alias[1]!)
    if (anchored) return { value: anchored.value, comment: comment ?? anchored.comment }
  }
  return { value, comment }
}

/** Collect `uses:` keys, skipping comments and block-scalar bodies. */
export function extractUses(text: string): UsesRef[] {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  const found: UsesRef[] = []
  const anchors = new Map<string, { value: string; comment: string | null }>()
  let blockIndent: number | null = null
  let jobsIndent: number | null = null
  let jobIndent: number | null = null
  let jobId: string | null = null

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!
    if (blockIndent !== null) {
      if (raw.trim() === '' || indentOf(raw) > blockIndent) continue
      blockIndent = null
    }
    if (/^\s*(#|$)/.test(raw)) continue
    const indent = indentOf(raw)
    const trimmed = raw.trim()
    if (isBlockScalarStart(trimmed)) {
      blockIndent = indent
      continue
    }

    if (jobsIndent === null && /^jobs:\s*(?:#.*)?$/.test(trimmed) && indent === 0) {
      jobsIndent = indent
      jobIndent = null
      jobId = null
    } else if (jobsIndent !== null) {
      if (indent <= jobsIndent && trimmed !== '') {
        jobsIndent = null
        jobId = null
      } else {
        const jobKey = trimmed.match(/^([A-Za-z0-9_-]+):\s*(?:#.*)?$/)
        if (jobKey && (jobIndent === null || indent === jobIndent) && indent > jobsIndent) {
          jobIndent = indent
          jobId = jobKey[1]!
        }
      }
    }

    const match = trimmed.match(/^(?:-\s*)?uses:\s*(.+)$/)
    if (!match) continue
    const parsed = splitValueAndComment(match[1]!)
    if (parsed.value === '') continue
    const resolved = resolveUsesValue(parsed.value, parsed.comment, anchors)
    if (resolved.value === '') continue
    found.push({
      line: i + 1,
      raw: trimmed,
      value: resolved.value,
      comment: resolved.comment,
      jobId,
    })
  }
  return found
}

export function isLocalAction(value: string): boolean {
  const v = value.trim()
  return v.startsWith('./') || v.startsWith('.\\') || v === '.' || v.startsWith('$/') || v.startsWith('$\\')
}

function refOf(value: string): string | null {
  const at = value.lastIndexOf('@')
  if (at <= 0 || at === value.length - 1) return null
  return value.slice(at + 1)
}

function jobContext(text: string, jobId: string | null): { riskyTrigger: boolean; write: boolean; secrets: boolean } {
  const triggers = triggerNames(text)
  const riskyTrigger = triggers.has('pull_request_target') || triggers.has('workflow_run')
  const split = splitJobs(text)
  const job = jobId ? split.jobs.find(item => item.id === jobId) : undefined
  const write = job ? (job.writePermissions || (!/^\s*permissions:/m.test(job.text) && split.workflowWrite)) : split.workflowWrite
  const secrets = job ? job.secrets : SECRET_REF.test(text)
  return { riskyTrigger, write, secrets }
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

export function findingsForUses(
  itemId: string,
  file: string,
  text: string,
  uses: UsesRef,
): SupplyFinding[] {
  if (isLocalAction(uses.value)) return []

  if (uses.value.startsWith('docker://')) {
    if (DIGEST.test(uses.value)) return []
    return [finding(
      'supply-workflow-docker',
      'medium',
      itemId,
      file,
      uses.line,
      uses.raw,
      { en: 'Docker action is not pinned to a digest', zhTW: 'Docker action 未釘選 digest' },
      {
        en: 'This uses: line points at a docker:// image without an @sha256 digest. Tags can move. Pin the image digest.',
        zhTW: '這行 uses: 指向沒有 @sha256 digest 的 docker:// 映像。tag 可以移動，請改釘 digest。',
      },
    )]
  }

  const ref = refOf(uses.value)
  if (ref && BRANCH_REF.test(ref)) {
    return [finding(
      'supply-workflow-branch',
      'high',
      itemId,
      file,
      uses.line,
      uses.raw,
      { en: 'Action is pinned to a mutable branch', zhTW: 'Action 釘在可移動的分支' },
      {
        en: 'This uses: line points at a branch such as main or master. The branch can move to a different commit. Pin a full 40-character commit SHA.',
        zhTW: '這行 uses: 指向 main 或 master 這類分支。分支可以移到別的 commit，請改釘完整 40 字元 commit SHA。',
      },
    )]
  }

  if (ref && FULL_SHA.test(ref)) {
    if (uses.comment) return []
    return [finding(
      'supply-workflow-sha-comment',
      'low',
      itemId,
      file,
      uses.line,
      uses.raw,
      { en: 'SHA pin is missing a trailing version comment', zhTW: 'SHA 釘選缺少後方版本註解' },
      {
        en: 'This uses: line is pinned to a full commit SHA, but the trailing comment that names the tag is missing. The comment is informational.',
        zhTW: '這行 uses: 已釘完整 commit SHA，但缺少標出版本 tag 的後方註解。這則屬於說明性質。',
      },
    )]
  }

  const ctx = jobContext(text, uses.jobId)
  const escalate = ctx.riskyTrigger || ctx.write || ctx.secrets
  const reasons: string[] = []
  if (ctx.riskyTrigger) reasons.push('pull_request_target or workflow_run')
  if (ctx.write) reasons.push('write permission')
  if (ctx.secrets) reasons.push('secrets in the job')
  const extra = reasons.length > 0 ? ` Escalated because the workflow has ${reasons.join(', ')}.` : ''
  const extraZh = reasons.length > 0 ? ` 因為 workflow 具有 ${reasons.join('、')}，嚴重度提高。` : ''
  return [finding(
    'supply-workflow-unpinned',
    escalate ? 'high' : 'medium',
    itemId,
    file,
    uses.line,
    uses.raw,
    { en: 'Action is not pinned to a full commit SHA', zhTW: 'Action 未釘選完整 commit SHA' },
    {
      en: `This uses: line references a mutable tag or branch instead of a full 40-character commit SHA.${extra} This scan does not resolve tags.`,
      zhTW: `這行 uses: 使用可移動的 tag 或分支，而不是完整 40 字元 commit SHA。${extraZh}這次掃描不會把 tag 解析成 SHA。`,
    },
  )]
}

function usesIdentity(uses: UsesRef): string {
  return `${uses.value}\0${uses.comment ?? ''}`
}

function changedUses(current: UsesRef[], baseText: string | undefined): UsesRef[] {
  if (baseText === undefined) return current
  const remaining = new Map<string, number>()
  for (const uses of extractUses(baseText)) {
    const key = usesIdentity(uses)
    remaining.set(key, (remaining.get(key) ?? 0) + 1)
  }
  const changed: UsesRef[] = []
  for (const uses of current) {
    const key = usesIdentity(uses)
    const left = remaining.get(key) ?? 0
    if (left > 0) {
      remaining.set(key, left - 1)
      continue
    }
    changed.push(uses)
  }
  return changed
}

function unclosedQuote(trimmed: string): boolean {
  const colon = trimmed.indexOf(':')
  const value = (colon === -1 ? trimmed : trimmed.slice(colon + 1)).trim()
  if (!(value.startsWith('"') || value.startsWith("'"))) return false
  const quote = value[0] as '"' | "'"
  for (let i = 1; i < value.length; i++) {
    const ch = value[i]
    if (ch === quote) return false
  }
  return true
}

/**
 * Conservative YAML well-formedness check for hook scans.
 * Block-scalar bodies are skipped. A true result means the hook should fail open.
 */
export function workflowYamlLooksMalformed(text: string): boolean {
  if (text.includes('\0')) return true
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  let blockIndent: number | null = null
  let sawYaml = false
  for (const raw of lines) {
    if (blockIndent !== null) {
      if (raw.trim() === '' || indentOf(raw) > blockIndent) continue
      blockIndent = null
    }
    if (/^\s*(#|$)/.test(raw)) continue
    const indent = indentOf(raw)
    const trimmed = raw.trim()
    if (isBlockScalarStart(trimmed)) {
      blockIndent = indent
      sawYaml = true
      continue
    }
    if (unclosedQuote(trimmed)) return true
    if (/^(?:---|\.\.\.)$/.test(trimmed)) {
      sawYaml = true
      continue
    }
    if (/^(?:-\s*)?(?:["']?[A-Za-z0-9_./$+-]+["']?\s*:)/.test(trimmed) || trimmed.startsWith('- ')) {
      sawYaml = true
      continue
    }
    if (indent > 0) continue
    return true
  }
  return text.trim() !== '' && !sawYaml
}

function reportPathFor(filePath: string): string {
  const posix = filePath.replace(/\\/g, '/')
  if (isWorkflowFile(posix) || isActionManifest(posix)) {
    const marker = posix.toLowerCase().lastIndexOf('/.github/workflows/')
    if (marker !== -1) return posix.slice(marker + 1)
    if (posix.toLowerCase().startsWith('.github/workflows/')) return posix
    return basename(posix) || posix
  }
  return basename(posix) || filePath
}

function buildWorkflowReport(
  inputPath: string,
  files: DiscoveredFile[],
  baseFiles: Map<string, string> | null,
  workflows: SupplyReport['workflows'],
): SupplyReport {
  const { items, findings } = scanFiles(files, baseFiles)
  const verdicts = aggregateVerdicts(items, findings, [])
  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: { path: inputPath },
    workflows,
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

/**
 * Scan proposed workflow or composite action text.
 * When `baseText` is set, only newly introduced or changed findings are reported.
 */
export function scanWorkflowContent(
  filePath: string,
  text: string,
  baseText?: string,
): SupplyReport {
  if (workflowYamlLooksMalformed(text)) {
    throw new Error('Workflow YAML is malformed')
  }
  const reportPath = reportPathFor(filePath)
  const bytes = Buffer.byteLength(text, 'utf8')
  if (bytes > HARD_FILE_BYTES) {
    return buildWorkflowReport(filePath, [{
      path: reportPath,
      abs: filePath,
      text: '',
      oversized: true,
      unscanned: true,
    }], null, { files: 1 })
  }
  if (isActionManifest(filePath) && !isWorkflowFile(filePath) && !isCompositeActionText(text)) {
    return buildWorkflowReport(filePath, [], null, { files: 0 })
  }
  const file: DiscoveredFile = {
    path: reportPath,
    abs: filePath,
    text,
    oversized: bytes > MAX_FILE_BYTES,
  }
  const baseFiles = baseText === undefined ? null : new Map([[reportPath, baseText]])
  return buildWorkflowReport(filePath, [file], baseFiles, { files: 1 })
}

function gitCwdFor(inputPath: string): string {
  const abs = resolve(inputPath)
  try {
    return statSync(abs).isDirectory() ? abs : dirname(abs)
  } catch {
    return abs
  }
}

function listRefWorkflowFiles(cwd: string, ref: string): string[] {
  const result = runGit(cwd, ['ls-tree', '-r', '--name-only', '-z', '--end-of-options', ref])
  if (result.code !== 0) {
    throw new Error(`Cannot list files at ${ref}: ${result.stderr.trim() || 'git ls-tree failed'}`)
  }
  return result.stdout.split('\0').filter(path => {
    if (path === '') return false
    const abs = join(cwd, path)
    if (isWorkflowFile(path) || isWorkflowFile(abs)) return true
    return isActionManifest(path)
  }).sort()
}

function readRefFile(cwd: string, ref: string, rel: string): string | undefined {
  const posix = rel.replace(/\\/g, '/')
  const shown = runGit(cwd, ['show', '--end-of-options', `${ref}:./${posix}`])
  if (shown.code !== 0) return undefined
  return shown.stdout
}

function readBaseFiles(cwd: string, ref: string, wanted: Set<string> | null): Map<string, string> {
  const files = new Map<string, string>()
  for (const rel of listRefWorkflowFiles(cwd, ref)) {
    if (wanted && !wanted.has(rel) && !wanted.has(rel.replace(/\\/g, '/'))) continue
    const text = readRefFile(cwd, ref, rel)
    if (text === undefined) continue
    if (isActionManifest(rel) && !isCompositeActionText(text) && !isWorkflowFile(rel)) continue
    files.set(rel.replace(/\\/g, '/'), text)
  }
  return files
}

function scanFiles(
  files: DiscoveredFile[],
  baseFiles: Map<string, string> | null,
): { items: SupplyItem[]; findings: SupplyFinding[] } {
  const items: SupplyItem[] = files.map(file => ({
    id: `workflow:${file.path}`,
    kind: 'workflow',
    path: file.path,
    files: [file.path],
  }))
  const findings: SupplyFinding[] = []
  for (const file of files) {
    const itemId = `workflow:${file.path}`
    if (file.oversized || file.unscanned) findings.push(oversizedFinding(itemId, file.path, file.unscanned === true))
    if (file.unscanned) continue
    const current = extractUses(file.text)
    const baseText = baseFiles ? baseFiles.get(file.path.replace(/\\/g, '/')) : undefined
    const selected = baseFiles ? changedUses(current, baseText) : current
    for (const uses of selected) findings.push(...findingsForUses(itemId, file.path, file.text, uses))
    const hardened = findingsForHardening({ itemId, file: file.path, text: file.text })
    if (!baseFiles) {
      findings.push(...hardened)
      continue
    }
    const previous = new Set(
      (baseText === undefined ? [] : findingsForHardening({ itemId, file: file.path, text: baseText }))
        .map(hardeningIdentity),
    )
    for (const hit of hardened) {
      if (!previous.has(hardeningIdentity(hit))) findings.push(hit)
    }
  }
  return { items, findings }
}

/** Scan GitHub Actions workflow and composite action files. Offline and deterministic. */
export function scanWorkflows(inputPath: string, options: ScanWorkflowsOptions = {}): SupplyReport {
  const discovery = discoverWorkflowFiles(inputPath)
  let baseFiles: Map<string, string> | null = null
  let workflows: SupplyReport['workflows'] = { files: discovery.files.length }

  if (options.base !== undefined) {
    const cwd = options.cwd ?? gitCwdFor(inputPath)
    const refs = resolveCompareRefs(cwd, options.base, '--workflows --base')
    const wanted = new Set(discovery.files.map(file => file.path.replace(/\\/g, '/')))
    const abs = resolve(inputPath)
    const single = statSync(abs).isFile()
    baseFiles = readBaseFiles(cwd, refs.baseRef, single ? wanted : null)
    workflows = { files: discovery.files.length, base: refs.baseRef, compare: refs.compareLabel }
  }

  return buildWorkflowReport(inputPath, discovery.files, baseFiles, workflows)
}
