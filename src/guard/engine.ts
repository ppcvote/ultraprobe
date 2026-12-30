/**
 * ultraprobe guard — evaluate one agent action against the policy.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { homedir } from 'node:os'
import type { GuardDecision, GuardEvent, GuardFinding, GuardOptions, GuardPolicy } from './types.js'
import { loadPolicy } from './policy.js'
import { inspectContent } from './inspect.js'
import { inspectPath, inspectPathsInText } from './paths.js'
import { inspectShell } from './shell.js'
import { inspectWithAtr, shouldScanAtr } from './atr.js'
import { writeAudit } from './audit.js'
import { clip, redactSecrets } from './redact.js'
import { decideFindings } from './decide.js'

const READ_TOOLS = /^(?:Read|read_file|read|cat|Glob|Grep|NotebookRead)$/i
const WRITE_TOOLS = /^(?:Write|Edit|MultiEdit|NotebookEdit|apply_patch|write_file|search_replace)$/i
const SHELL_TOOLS = /^(?:Bash|PowerShell|Shell|exec_command)$/i

export async function evaluateGuard(event: GuardEvent, options: GuardOptions = {}): Promise<GuardDecision> {
  const started = (options.now ?? Date.now)()
  const home = options.home ?? event.home ?? homedir()
  const cwd = options.cwd ?? event.cwd ?? process.cwd()
  const policy = options.policy ?? loadPolicy({ cwd, home, path: options.policyPath, mode: options.mode })
  if (options.mode) policy.mode = options.mode

  const findings: GuardFinding[] = inspectEvent(event, policy, cwd, home).map(f => ({ ...f, source: f.source ?? 'ultraprobe' }))

  const atrText = [event.command, event.text, ...(event.paths ?? [])].filter(Boolean).join('\n')
  const atrEnabled = options.atr ?? policy.atr
  const atr = options.atrInspect
    ? await options.atrInspect(atrText)
    : shouldScanAtr(event)
      ? await inspectWithAtr(atrText, atrEnabled, home, policy.mode)
      : { findings: [], status: 'skipped' as const }
  findings.push(...atr.findings)
  if (atr.status === 'failed') {
    findings.push({
      rule: 'atr-failure',
      severity: 'critical',
      message: 'ATR cache, load, or evaluation failed',
      source: 'ultraprobe',
    })
  }

  const unique = dedupe(findings)
  const action = decideFindings(unique, policy)
  const reason = unique.length === 0
    ? 'No guard findings'
    : unique.map(f => f.message).join('; ')

  const decision: GuardDecision = {
    action,
    mode: policy.mode,
    findings: unique,
    reason: redactSecrets(reason),
    elapsedMs: Math.max(0, (options.now ?? Date.now)() - started),
    atr: atr.status,
  }

  const logPath = options.logPath ?? policy.auditLog
  if (logPath) {
    try { writeAudit(logPath, event, decision) } catch { /* logging must not break the agent */ }
  }
  return decision
}

function inspectEvent(event: GuardEvent, policy: GuardPolicy, cwd: string, home: string): GuardFinding[] {
  const findings: GuardFinding[] = []
  const tool = event.toolName ?? ''
  const text = event.text ?? ''
  const command = event.command ?? ''

  if (event.surface === 'prompt' || event.surface === 'tool-description' || event.surface === 'tool-result' || event.surface === 'mcp') {
    findings.push(...inspectContent(text || command))
  }

  if (event.surface === 'tool-args' || event.surface === 'shell' || event.surface === 'path') {
    if (command || SHELL_TOOLS.test(tool)) findings.push(...inspectShell(command || text, policy, cwd, home))
    const kind: 'read' | 'write' = WRITE_TOOLS.test(tool) ? 'write' : 'read'
    for (const p of event.paths ?? []) findings.push(...inspectPath(p, kind, policy, cwd, home))
    if (text && (READ_TOOLS.test(tool) || WRITE_TOOLS.test(tool) || event.surface === 'path')) {
      findings.push(...inspectPathsInText(text, kind, policy, cwd, home))
    }
    if (text && !SHELL_TOOLS.test(tool)) findings.push(...inspectContent(text))
  }

  return findings
}

function dedupe(findings: GuardFinding[]): GuardFinding[] {
  const seen = new Set<string>()
  return findings.filter(f => {
    const key = `${f.rule}:${f.message}:${f.evidence ?? ''}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

export function eventFromHook(input: Record<string, unknown>): GuardEvent {
  const eventName = String(input.hook_event_name ?? '')
  const cwd = typeof input.cwd === 'string' ? input.cwd : process.cwd()
  if (eventName === 'UserPromptSubmit') {
    return { surface: 'prompt', text: String(input.prompt ?? ''), cwd }
  }
  const toolName = String(input.tool_name ?? '')
  const toolInput = (input.tool_input && typeof input.tool_input === 'object')
    ? input.tool_input as Record<string, unknown>
    : {}
  const command = typeof toolInput.command === 'string' ? toolInput.command : undefined
  const paths = collectToolPaths(toolInput)
  const text = stringifyUnknown(eventName === 'PostToolUse' ? input.tool_response : toolInput)
  const surface = eventName === 'PostToolUse' ? 'tool-result' : SHELL_TOOLS.test(toolName) ? 'shell' : 'tool-args'
  return { surface, toolName, command, paths, text, cwd }
}

function collectToolPaths(input: Record<string, unknown>): string[] {
  const keys = ['file_path', 'filepath', 'filePath', 'path', 'target_file', 'target', 'filename', 'notebook_path', 'dest', 'destination', 'source']
  const out: string[] = []
  for (const key of keys) {
    if (typeof input[key] === 'string') out.push(input[key] as string)
  }
  return out
}

function stringifyUnknown(value: unknown): string {
  if (typeof value === 'string') return value
  if (value == null) return ''
  try { return JSON.stringify(value) } catch { return String(value) }
}

export function findingSummary(decision: GuardDecision): string {
  if (decision.findings.length === 0) return 'UltraProbe guard: allow'
  return clip(`UltraProbe guard (${decision.action}): ${decision.reason}`, 400)
}
