/**
 * ultraprobe — offline GitHub Actions workflow hardening checks.
 * Reads workflow text only. Does not resolve tags, call the network, or execute jobs.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { Severity } from '../types.js'
import type { SupplyFinding } from './types.js'

const FULL_SHA = /^[0-9a-f]{40}$/i
const EXPR = /\$\{\{\s*([^}]+?)\s*\}\}/g
const RISKY_WRITE_TRIGGERS = new Set(['pull_request_target', 'issue_comment', 'pull_request_review_comment', 'workflow_run'])
const UNTRUSTED_CHECKOUT_TRIGGERS = new Set(['pull_request_target', 'workflow_run', 'issue_comment', 'pull_request_review_comment'])
const BROAD_WRITE_SCOPES = new Set(['contents', 'packages', 'id-token', 'actions'])

const UNTRUSTED_FIELD = new RegExp([
  String.raw`github\.event\.issue\.(?:title|body)\b`,
  String.raw`github\.event\.pull_request\.(?:title|body)\b`,
  String.raw`github\.event\.pull_request\.head\.(?:ref|label)\b`,
  String.raw`github\.event\.comment\.body\b`,
  String.raw`github\.event\.review\.body\b`,
  String.raw`github\.event\.review_comment\.body\b`,
  String.raw`github\.event\.discussion\.(?:title|body)\b`,
  String.raw`github\.event\.discussion_comment\.body\b`,
  String.raw`github\.event\.head_commit\.(?:message|author\.(?:name|email))\b`,
  String.raw`github\.event\.commits(?:\.[A-Za-z0-9_]+|\[\*\]|\[[0-9]+\])?\.(?:message|author\.(?:name|email))\b`,
  String.raw`github\.event\.pages(?:\.[A-Za-z0-9_]+|\[\*\]|\[[0-9]+\])?\.page_name\b`,
  String.raw`github\.event\.workflow_run\.(?:head_branch|display_title|head_commit\.message)\b`,
  String.raw`github\.event\.client_payload\b`,
  String.raw`github\.head_ref\b`,
].join('|'))

const UNTRUSTED_CHECKOUT = new RegExp([
  String.raw`github\.event\.pull_request\.head\.(?:sha|ref|repo)\b`,
  String.raw`github\.head_ref\b`,
  String.raw`github\.event\.workflow_run\.head(?:_sha|_branch|_commit|_repository)?\b`,
  String.raw`refs/pull/.+/(?:head|merge)\b`,
].join('|'))

const BUILD_OR_TEST = /(?:^|[\s;&|])(?:npm|npx|yarn|pnpm|bun|pip3?|poetry|uv|pytest|python3?|cargo|rustc|go|make|cmake|mvn|gradlew?|dotnet|composer|bundle|rake|rspec|jest|mocha|vitest|tox|nox)\b|(?:^|[\s;&|])(?:\.\/|bash\s+\S|sh\s+\S)/i

export interface HardenFindingInput {
  itemId: string
  file: string
  text: string
}

interface ParsedStep {
  line: number
  raw: string
  uses: string | null
  run: string | null
  runLine: number
  script: string | null
  scriptLine: number
  checkoutRef: string | null
  checkoutRefLine: number
  checkoutRepo: string | null
}

interface ParsedJob {
  id: string
  line: number
  text: string
  uses: string | null
  usesLine: number
  secretsInherit: boolean
  secretsLine: number
  hasPermissions: boolean
  permissionsSnippet: string
  permissionsLine: number
  broadWrite: boolean
  writeAll: boolean
  secrets: boolean
  steps: ParsedStep[]
}

interface ParsedWorkflow {
  composite: boolean
  triggers: Set<string>
  hasTopPermissions: boolean
  topBroadWrite: boolean
  topWriteAll: boolean
  jobs: ParsedJob[]
  compositeSteps: ParsedStep[]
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
      return { value: stripQuotes(rest.slice(0, i)), comment: rest.slice(i + 1).trim() || null }
    }
  }
  return { value: stripQuotes(rest), comment: null }
}

function isBlockScalarStart(trimmed: string): boolean {
  return /:\s*[|>][+-]?\s*(?:#.*)?$/.test(trimmed)
}

function snippetOf(line: string): string {
  const trimmed = line.trim()
  return trimmed.length > 200 ? `${trimmed.slice(0, 197)}...` : trimmed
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

/** Same trigger reader as the pin scan: quoted `on`, any child indent, list/map/string forms. */
export function workflowTriggerNames(text: string): Set<string> {
  const names = new Set<string>()
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  let inOn = false
  let onIndent = 0
  let blockIndent: number | null = null

  const addInline = (rest: string) => {
    const cleaned = rest.replace(/#.*$/, '').trim()
    if (cleaned === '') return
    if (cleaned.startsWith('{')) {
      for (const match of cleaned.matchAll(/([A-Za-z0-9_]+)\s*:/g)) names.add(match[1]!)
      return
    }
    for (const part of cleaned.replace(/^\[/, '').replace(/\]$/, '').split(',')) {
      const name = stripQuotes(part)
      if (name) names.add(name)
    }
  }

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
      const rest = onLine[1]!.trim()
      if (rest !== '') {
        addInline(rest)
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
        const rest = onLine[1]!.trim()
        if (rest !== '') {
          addInline(rest)
          inOn = false
        }
      }
      continue
    }
    const key = trimmed.match(/^["']?([A-Za-z0-9_]+)["']?\s*:/)
    if (key && indent > onIndent) names.add(key[1]!)
    else if (trimmed.startsWith('- ')) {
      const name = stripQuotes(trimmed.slice(2).replace(/#.*$/, ''))
      if (name) names.add(name)
    }
  }
  return names
}

function permissionFlags(block: string): { present: boolean; broadWrite: boolean; writeAll: boolean; snippet: string; line: number } {
  const lines = block.split(/\r?\n/)
  let inPerms = false
  let permIndent = 0
  let present = false
  let broadWrite = false
  let writeAll = false
  let snippet = ''
  let line = 1
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!
    if (/^\s*(#|$)/.test(raw)) continue
    const indent = indentOf(raw)
    const trimmed = raw.trim()
    const start = trimmed.match(/^["']?permissions["']?\s*:\s*(.*)$/)
    if (start) {
      present = true
      snippet = snippetOf(raw)
      line = i + 1
      const rest = start[1]!.replace(/#.*$/, '').trim()
      if (/^write-all$/i.test(rest)) {
        writeAll = true
        broadWrite = true
      }
      inPerms = rest === ''
      permIndent = indent
      continue
    }
    if (!inPerms) continue
    if (indent <= permIndent && trimmed !== '') {
      inPerms = false
      continue
    }
    const entry = trimmed.match(/^["']?([A-Za-z0-9_-]+)["']?\s*:\s*(\S+)/)
    if (!entry) continue
    const scope = entry[1]!
    const value = entry[2]!.replace(/#.*$/, '')
    if (/^write-all$/i.test(value) || (BROAD_WRITE_SCOPES.has(scope) && /^write$/i.test(value))) {
      broadWrite = true
      snippet = snippetOf(raw)
      line = i + 1
    }
  }
  return { present, broadWrite, writeAll, snippet, line }
}

function parseSteps(lines: string[], start: number, end: number, stepsIndent: number): ParsedStep[] {
  const steps: ParsedStep[] = []
  let current: ParsedStep | null = null
  let blockIndent: number | null = null
  let blockTarget: 'run' | 'script' | null = null
  let withIndent: number | null = null
  let anchors = new Map<string, string>()

  const resolveAnchor = (value: string): string => {
    const defined = value.match(/^&([A-Za-z0-9_-]+)\s+(.+)$/)
    if (defined) {
      anchors.set(defined[1]!, defined[2]!.trim())
      return defined[2]!.trim()
    }
    const alias = value.match(/^\*([A-Za-z0-9_-]+)$/)
    if (alias && anchors.has(alias[1]!)) return anchors.get(alias[1]!)!
    return value
  }

  const flush = () => {
    if (current) steps.push(current)
    current = null
    withIndent = null
    blockTarget = null
  }

  for (let i = start; i < end; i++) {
    const raw = lines[i]!
    if (blockIndent !== null) {
      if (raw.trim() === '' || indentOf(raw) > blockIndent) {
        if (current && blockTarget === 'run') current.run = `${current.run ?? ''}${raw}\n`
        if (current && blockTarget === 'script') current.script = `${current.script ?? ''}${raw}\n`
        continue
      }
      blockIndent = null
      blockTarget = null
    }
    if (/^\s*(#|$)/.test(raw)) continue
    const indent = indentOf(raw)
    const trimmed = raw.trim()

    if (trimmed.startsWith('- ') && indent >= stepsIndent) {
      flush()
      current = {
        line: i + 1,
        raw: trimmed,
        uses: null,
        run: null,
        runLine: i + 1,
        script: null,
        scriptLine: i + 1,
        checkoutRef: null,
        checkoutRefLine: i + 1,
        checkoutRepo: null,
      }
      const rest = trimmed.slice(2)
      applyStepKey(current, rest, i + 1, resolveAnchor)
      if (isBlockScalarStart(rest)) {
        blockIndent = indent
        blockTarget = rest.startsWith('run:') || rest.includes(' run:') ? 'run' : rest.includes('script:') ? 'script' : 'run'
        if (blockTarget === 'run') current.run = ''
        if (blockTarget === 'script') current.script = ''
      }
      continue
    }
    if (!current) continue
    if (indent <= stepsIndent && trimmed !== '') {
      flush()
      continue
    }

    if (/^with:\s*(?:#.*)?$/.test(trimmed)) {
      withIndent = indent
      continue
    }
    if (withIndent !== null && indent <= withIndent && trimmed !== '') withIndent = null

    if (isBlockScalarStart(trimmed)) {
      blockIndent = indent
      if (/^run:/.test(trimmed)) {
        blockTarget = 'run'
        current.run = ''
        current.runLine = i + 1
      } else if (/^script:/.test(trimmed) || (withIndent !== null && /^script:/.test(trimmed))) {
        blockTarget = 'script'
        current.script = ''
        current.scriptLine = i + 1
      } else {
        blockTarget = null
      }
      continue
    }

    applyStepKey(current, trimmed, i + 1, resolveAnchor)
    if (withIndent !== null) {
      const ref = trimmed.match(/^ref:\s*(.+)$/)
      if (ref) {
        current.checkoutRef = resolveAnchor(splitValueAndComment(ref[1]!).value)
        current.checkoutRefLine = i + 1
      }
      const repo = trimmed.match(/^repository:\s*(.+)$/)
      if (repo) current.checkoutRepo = resolveAnchor(splitValueAndComment(repo[1]!).value)
      const script = trimmed.match(/^script:\s*(.+)$/)
      if (script && !isBlockScalarStart(trimmed)) {
        current.script = resolveAnchor(splitValueAndComment(script[1]!).value)
        current.scriptLine = i + 1
      }
    }
  }
  flush()
  return steps
}

function applyStepKey(
  step: ParsedStep,
  trimmed: string,
  line: number,
  resolveAnchor: (value: string) => string,
): void {
  const uses = trimmed.match(/^(?:-\s*)?uses:\s*(.+)$/)
  if (uses) step.uses = resolveAnchor(splitValueAndComment(uses[1]!).value)
  const run = trimmed.match(/^(?:-\s*)?run:\s*(.+)$/)
  if (run && !isBlockScalarStart(trimmed)) {
    step.run = resolveAnchor(splitValueAndComment(run[1]!).value)
    step.runLine = line
  }
}

function parseJobs(text: string): { preamble: string; jobs: ParsedJob[] } {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  let jobsIndent: number | null = null
  let jobIndent: number | null = null
  let current: { id: string; line: number; lines: string[] } | null = null
  const jobs: ParsedJob[] = []
  const preamble: string[] = []
  let blockIndent: number | null = null

  const flush = () => {
    if (!current) return
    jobs.push(parseJob(current.id, current.line, current.lines))
    current = null
  }

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!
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
    if (trimmed !== '' && !trimmed.startsWith('#') && isBlockScalarStart(trimmed)) blockIndent = indent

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
    const jobKey = trimmed.match(/^["']?([A-Za-z0-9_-]+)["']?\s*:\s*(?:#.*)?$/)
    if (jobKey && (jobIndent === null || indent === jobIndent) && indent > jobsIndent) {
      flush()
      jobIndent = indent
      current = { id: jobKey[1]!, line: i + 1, lines: [raw] }
      continue
    }
    if (current) current.lines.push(raw)
  }
  flush()
  return { preamble: preamble.join('\n'), jobs }
}

function parseJob(id: string, line: number, jobLines: string[]): ParsedJob {
  const text = jobLines.join('\n')
  const perms = permissionFlags(text)
  let uses: string | null = null
  let usesLine = line
  let secretsInherit = false
  let secretsLine = line
  let steps: ParsedStep[] = []
  let blockIndent: number | null = null
  const jobIndent = indentOf(jobLines[0] ?? '')

  for (let i = 0; i < jobLines.length; i++) {
    const raw = jobLines[i]!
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
    if (indent === jobIndent + 2 || indent === jobIndent + 4) {
      const usesMatch = trimmed.match(/^uses:\s*(.+)$/)
      if (usesMatch && indent <= jobIndent + 2) {
        uses = splitValueAndComment(usesMatch[1]!).value
        usesLine = line + i
      }
      if (/^secrets:\s*inherit\s*(?:#.*)?$/.test(trimmed)) {
        secretsInherit = true
        secretsLine = line + i
      }
      if (/^steps:\s*(?:#.*)?$/.test(trimmed)) {
        steps = parseSteps(jobLines, i + 1, jobLines.length, indent + 2)
        for (const step of steps) {
          step.line = line + step.line - 1
          step.runLine = line + step.runLine - 1
          step.scriptLine = line + step.scriptLine - 1
          step.checkoutRefLine = line + step.checkoutRefLine - 1
        }
      }
    }
  }

  return {
    id,
    line,
    text,
    uses,
    usesLine,
    secretsInherit,
    secretsLine,
    hasPermissions: perms.present,
    permissionsSnippet: perms.snippet,
    permissionsLine: perms.line === 1 ? line : line + perms.line - 1,
    broadWrite: perms.broadWrite,
    writeAll: perms.writeAll,
    secrets: /(?:\$\{\{\s*secrets\.|\bsecrets\.[A-Za-z_][A-Za-z0-9_]*|\bsecrets:\s*inherit\b)/.test(text),
    steps,
  }
}

function parseCompositeSteps(text: string): ParsedStep[] {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim()
    if (/^steps:\s*(?:#.*)?$/.test(trimmed)) {
      return parseSteps(lines, i + 1, lines.length, indentOf(lines[i]!) + 2)
    }
  }
  return []
}

function isCompositeText(text: string): boolean {
  return /(?:^|\n)\s*using:\s*['"]?composite['"]?\s*(?:#.*)?$/im.test(text)
}

function parseWorkflow(text: string): ParsedWorkflow {
  const composite = isCompositeText(text)
  if (composite) {
    return {
      composite: true,
      triggers: new Set(),
      hasTopPermissions: false,
      topBroadWrite: false,
      topWriteAll: false,
      jobs: [],
      compositeSteps: parseCompositeSteps(text),
    }
  }
  const split = parseJobs(text)
  const top = permissionFlags(split.preamble)
  return {
    composite: false,
    triggers: workflowTriggerNames(text),
    hasTopPermissions: top.present,
    topBroadWrite: top.broadWrite,
    topWriteAll: top.writeAll,
    jobs: split.jobs,
    compositeSteps: [],
  }
}

function expressionsIn(text: string): string[] {
  const found: string[] = []
  EXPR.lastIndex = 0
  let match: RegExpExecArray | null
  while ((match = EXPR.exec(text))) found.push(match[1]!.trim())
  return found
}

function hasUntrustedExpression(text: string): boolean {
  return expressionsIn(text).some(expr => UNTRUSTED_FIELD.test(expr))
}

function isCheckoutAction(uses: string | null): boolean {
  if (!uses) return false
  return /(?:^|\/)actions\/checkout(?:@|$)/i.test(uses) || /^actions\/checkout@/i.test(uses)
}

function isGithubScript(uses: string | null): boolean {
  if (!uses) return false
  return /(?:^|\/)actions\/github-script(?:@|$)/i.test(uses)
}

function untrustedCheckout(step: ParsedStep): boolean {
  if (!isCheckoutAction(step.uses)) return false
  const ref = `${step.checkoutRef ?? ''} ${step.checkoutRepo ?? ''}`
  return UNTRUSTED_CHECKOUT.test(ref)
}

const GH_PR_CHECKOUT = /\bgh\s+pr\s+checkout\b/i
const GIT_FETCH_PULL = /\bgit\s+fetch\b[^\n]*\bpull\//i
const GIT_CHECKOUT = /\bgit\s+(?:checkout|switch)\b/i

function untrustedCheckoutRun(run: string | null): boolean {
  if (!run) return false
  if (GH_PR_CHECKOUT.test(run)) return true
  return GIT_FETCH_PULL.test(run) && GIT_CHECKOUT.test(run)
}

function fetchesPullRef(run: string | null): boolean {
  return !!run && GIT_FETCH_PULL.test(run)
}

function gitCheckoutRun(run: string | null): boolean {
  return !!run && GIT_CHECKOUT.test(run)
}

function untrustedCheckoutStep(step: ParsedStep): boolean {
  return untrustedCheckout(step) || untrustedCheckoutRun(step.run)
}

const PULL_REQUEST_HEAD_REF = /github\.event\.pull_request\.head\.(?:sha|ref|repo)\b|github\.head_ref\b/
const WORKFLOW_RUN_HEAD_REF = /github\.event\.workflow_run\.head(?:_sha|_branch|_commit|_repository)?\b|refs\/pull\//

/**
 * pull_request plus workflow_run is a common cache/comment pattern.
 * Checking out github.event.pull_request.head.* on that mix is the unprivileged
 * pull_request path. A workflow_run-only job, or a checkout of the workflow_run
 * head, stays privileged.
 */
function privilegedUntrustedCheckout(triggers: Set<string>, step: ParsedStep): boolean {
  if (![...triggers].some(name => UNTRUSTED_CHECKOUT_TRIGGERS.has(name))) return false
  const commentOrTarget = triggers.has('pull_request_target')
    || triggers.has('issue_comment')
    || triggers.has('pull_request_review_comment')
  if (commentOrTarget) return untrustedCheckoutStep(step)
  if (!triggers.has('workflow_run')) return false
  if (untrustedCheckoutRun(step.run)) return true
  if (!untrustedCheckout(step)) return false
  if (!triggers.has('pull_request')) return true
  const ref = `${step.checkoutRef ?? ''} ${step.checkoutRepo ?? ''}`
  if (WORKFLOW_RUN_HEAD_REF.test(ref)) return true
  if (PULL_REQUEST_HEAD_REF.test(ref)) return false
  return true
}

function checkoutSnippet(step: ParsedStep, lines: string[]): { line: number; snippet: string } {
  if (untrustedCheckout(step)) {
    return { line: step.checkoutRefLine, snippet: snippetOf(lines[step.checkoutRefLine - 1] ?? step.raw) }
  }
  const body = step.run ?? step.raw
  const hit = body.split(/\r?\n/).find(part => GH_PR_CHECKOUT.test(part) || GIT_FETCH_PULL.test(part) || GIT_CHECKOUT.test(part))
  return { line: step.runLine, snippet: snippetOf(hit ?? step.raw) }
}

function isBuildStep(step: ParsedStep): boolean {
  if (step.uses && (step.uses.startsWith('./') || step.uses.startsWith('.\\') || step.uses.startsWith('$/'))) return true
  if (!step.run) return false
  return BUILD_OR_TEST.test(step.run)
}

function jobHasWrite(job: ParsedJob, parsed: ParsedWorkflow): boolean {
  if (job.hasPermissions) return job.broadWrite || job.writeAll
  return parsed.topBroadWrite || parsed.topWriteAll
}

function reusableUnpinned(uses: string): boolean {
  const value = uses.trim()
  if (value.startsWith('./') || value.startsWith('.\\') || value.startsWith('$/') || value.startsWith('$\\')) return false
  const at = value.lastIndexOf('@')
  if (at <= 0 || at === value.length - 1) return true
  return !FULL_SHA.test(value.slice(at + 1))
}

function injectionHits(steps: ParsedStep[]): Array<{ line: number; snippet: string }> {
  const hits: Array<{ line: number; snippet: string }> = []
  for (const step of steps) {
    if (step.run && hasUntrustedExpression(step.run)) {
      const lineText = step.run.split(/\r?\n/).find(part => hasUntrustedExpression(part)) ?? step.raw
      hits.push({ line: step.runLine, snippet: snippetOf(lineText) })
    }
    if (isGithubScript(step.uses) && step.script && hasUntrustedExpression(step.script)) {
      const lineText = step.script.split(/\r?\n/).find(part => hasUntrustedExpression(part)) ?? step.raw
      hits.push({ line: step.scriptLine, snippet: snippetOf(lineText) })
    }
  }
  return hits
}

/** Hardening findings for one workflow or composite action file. */
export function findingsForHardening(input: HardenFindingInput): SupplyFinding[] {
  const { itemId, file, text } = input
  const parsed = parseWorkflow(text)
  const findings: SupplyFinding[] = []
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)

  const injectionSteps = parsed.composite ? parsed.compositeSteps : parsed.jobs.flatMap(job => job.steps)
  for (const hit of injectionHits(injectionSteps)) {
    findings.push(finding(
      'supply-workflow-script-injection',
      'high',
      itemId,
      file,
      hit.line,
      hit.snippet,
      { en: 'Untrusted event data is interpolated into a script', zhTW: '未受信任的事件資料被插入腳本' },
      {
        en: 'A run: or actions/github-script script: value interpolates attacker-controlled github.event text such as a title, body, comment, or head ref. Pass the value through env: and read the environment variable instead.',
        zhTW: 'run: 或 actions/github-script 的 script: 插入了可由攻擊者控制的 github.event 文字，例如標題、內文、留言或 head ref。請改放到 env:，再讀環境變數。',
      },
    ))
  }

  if (parsed.composite) return findings

  const riskyCheckout = [...parsed.triggers].some(name => UNTRUSTED_CHECKOUT_TRIGGERS.has(name))
  const riskyWrite = [...parsed.triggers].some(name => RISKY_WRITE_TRIGGERS.has(name))
  let sawUntrustedBuild = false

  if (riskyCheckout) {
    for (const job of parsed.jobs) {
      let checkout: ParsedStep | null = null
      let pendingFetch = false
      for (const step of job.steps) {
        if (!checkout && fetchesPullRef(step.run) && !gitCheckoutRun(step.run) && !GH_PR_CHECKOUT.test(step.run ?? '')) {
          pendingFetch = true
          continue
        }
        const privilegedCheckout = privilegedUntrustedCheckout(parsed.triggers, step)
          || (pendingFetch && gitCheckoutRun(step.run) && (
            parsed.triggers.has('pull_request_target')
            || parsed.triggers.has('issue_comment')
            || parsed.triggers.has('pull_request_review_comment')
            || parsed.triggers.has('workflow_run')
          ))
        if (!checkout && privilegedCheckout) {
          checkout = step
          pendingFetch = false
          if (!isBuildStep(step)) continue
        }
        if (checkout && isBuildStep(step)) {
          const critical = job.secrets || jobHasWrite(job, parsed)
          sawUntrustedBuild = true
          const evidence = checkoutSnippet(checkout, lines)
          findings.push(finding(
            'supply-workflow-untrusted-checkout',
            critical ? 'critical' : 'high',
            itemId,
            file,
            evidence.line,
            evidence.snippet,
            {
              en: 'Privileged workflow checks out untrusted pull request code and runs it',
              zhTW: '具特權的 workflow 簽出未受信任的 PR 程式並執行',
            },
            {
              en: critical
                ? 'This pull_request_target, workflow_run, issue_comment, or pull_request_review_comment job checks out the pull request head and then runs build, install, or test steps while the job has secrets or write permissions.'
                : 'This pull_request_target, workflow_run, issue_comment, or pull_request_review_comment job checks out the pull request head and then runs build, install, or test steps. That code is untrusted.',
              zhTW: critical
                ? '這個 pull_request_target、workflow_run、issue_comment 或 pull_request_review_comment job 簽出 PR head，接著執行建置、安裝或測試，且 job 帶有 secrets 或 write 權限。'
                : '這個 pull_request_target、workflow_run、issue_comment 或 pull_request_review_comment job 簽出 PR head，接著執行建置、安裝或測試。那些程式碼未受信任。',
            },
          ))
          break
        }
      }
    }
  }

  if (!parsed.hasTopPermissions) {
    for (const job of parsed.jobs) {
      if (job.hasPermissions) continue
      findings.push(finding(
        'supply-workflow-permissions-missing',
        'low',
        itemId,
        file,
        job.line,
        `permissions: missing (job ${job.id})`,
        { en: 'Workflow is missing permissions', zhTW: 'Workflow 缺少 permissions' },
        {
          en: 'Neither the workflow nor this job sets permissions:. The default GITHUB_TOKEN may still be write. Set least-privilege permissions at the workflow or job level.',
          zhTW: 'workflow 與這個 job 都沒有設定 permissions:。預設 GITHUB_TOKEN 仍可能是 write。請在 workflow 或 job 層設定最小權限。',
        },
      ))
    }
  }

  if (riskyWrite) {
    const jobsToCheck = parsed.jobs.length > 0 ? parsed.jobs : []
    for (const job of jobsToCheck) {
      const broad = job.hasPermissions ? job.broadWrite : parsed.topBroadWrite
      if (!broad) continue
      const snippet = job.hasPermissions
        ? (job.permissionsSnippet || `permissions: write (job ${job.id})`)
        : (permissionFlags(parsed.jobs.length ? text.split(/^jobs:/m)[0] ?? '' : text).snippet || 'permissions: write-all')
      findings.push(finding(
        'supply-workflow-permissions-broad',
        sawUntrustedBuild ? 'high' : 'medium',
        itemId,
        file,
        job.hasPermissions ? job.permissionsLine : 1,
        snippetOf(snippet),
        { en: 'Risky trigger grants broad write permissions', zhTW: '高風險觸發條件授予過寬的 write 權限' },
        {
          en: sawUntrustedBuild
            ? 'This pull_request_target, issue_comment, pull_request_review_comment, or workflow_run workflow grants write-all or contents/packages/id-token/actions write, and a job also checks out untrusted pull request code.'
            : 'This pull_request_target, issue_comment, pull_request_review_comment, or workflow_run workflow grants write-all or contents/packages/id-token/actions write. Prefer read permissions unless a later job truly needs a write.',
          zhTW: sawUntrustedBuild
            ? '這個 pull_request_target、issue_comment、pull_request_review_comment 或 workflow_run workflow 授予 write-all 或 contents/packages/id-token/actions write，且有 job 簽出未受信任的 PR 程式。'
            : '這個 pull_request_target、issue_comment、pull_request_review_comment 或 workflow_run workflow 授予 write-all 或 contents/packages/id-token/actions write。除非後續 job 真的需要寫入，否則請改為 read。',
        },
      ))
    }
  }

  for (const job of parsed.jobs) {
    if (!job.secretsInherit || !job.uses) continue
    if (!reusableUnpinned(job.uses)) continue
    findings.push(finding(
      'supply-workflow-secrets-inherit',
      'medium',
      itemId,
      file,
      job.secretsLine,
      snippetOf(lines[job.secretsLine - 1] ?? 'secrets: inherit'),
      { en: 'secrets: inherit is passed to an unpinned reusable workflow', zhTW: 'secrets: inherit 傳給未釘選的 reusable workflow' },
      {
        en: 'This job passes secrets: inherit to a reusable workflow that is not pinned to a full commit SHA. Pin the reusable workflow, or pass only the secrets it needs.',
        zhTW: '這個 job 把 secrets: inherit 傳給未釘選完整 commit SHA 的 reusable workflow。請改釘 reusable workflow，或只傳必要的 secrets。',
      },
    ))
  }

  return findings
}

export function hardeningIdentity(finding: SupplyFinding): string {
  return `${finding.ruleId}\0${finding.evidence.snippet}`
}
