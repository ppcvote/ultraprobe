/**
 * ultraprobe hooks — read one agent hook event from stdin and decide.
 * Blocks only on high/critical supply findings. Scanner errors fail open
 * with a visible warning.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { scanSupply, supplyGateFailed } from '../supply/scan.js'
import { scanPublishedPackage } from '../supply/package-scan.js'
import { scanAgentRules } from '../supply/rules-scan.js'
import type { RegistryHttp } from '../supply/registry.js'
import type { SupplyReport } from '../supply/types.js'
import { detectPackageInstalls } from './detect.js'
import {
  filesFromApplyPatch, instructionTempRelPath, isAgentInstructionPath, isHookScanPath, scanTargetFor,
} from './paths.js'
import { shellForTool } from './parse.js'
import type { HookAgent } from './snippet.js'

export interface HookRunResult {
  stdout: string
  stderr: string
  exitCode: number
}

export interface HookRunOptions {
  agent?: HookAgent
  http?: RegistryHttp
  scanPackage?: (spec: string) => Promise<SupplyReport>
  scanPath?: (path: string) => SupplyReport
  scanRules?: (path: string) => SupplyReport
}

const FAIL_OPEN = 'UltraProbe could not finish the supply check. The action was allowed. Review the skill, MCP config, instruction file, or package yourself.'

function json(value: unknown): HookRunResult {
  return { stdout: `${JSON.stringify(value)}\n`, stderr: '', exitCode: 0 }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null
}

function detectAgent(input: Record<string, unknown>, requested?: HookAgent): HookAgent {
  if (requested) return requested
  const event = String(input.hook_event_name ?? '')
  if (event === 'beforeShellExecution' || event === 'afterFileEdit' || event === 'preToolUse') return 'cursor'
  if (typeof input.turn_id === 'string') return 'codex'
  if (typeof input.cursor_version === 'string') return 'cursor'
  return 'claude-code'
}

function findingReason(report: SupplyReport, label: string): string {
  const hits = report.findings.filter(f => f.severity === 'high' || f.severity === 'critical')
  const top = hits[0]
  const detail = top ? `${top.severity} ${top.ruleId}: ${top.title.en}` : `highest ${report.summary.highest ?? 'none'}`
  return `UltraProbe blocked ${label}: ${detail}`
}

function claudeDeny(reason: string): HookRunResult {
  return json({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: reason,
    },
  })
}

function claudeWarn(eventName: string, message: string): HookRunResult {
  if (eventName === 'PreToolUse') {
    return json({
      systemMessage: message,
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        additionalContext: message,
      },
    })
  }
  return json({ systemMessage: message })
}

function claudePass(): HookRunResult {
  return { stdout: '', stderr: '', exitCode: 0 }
}

function cursorDecision(allow: boolean, message?: string): HookRunResult {
  if (allow) {
    return json(message ? { permission: 'allow', user_message: message, agent_message: message } : { permission: 'allow' })
  }
  return json({
    permission: 'deny',
    user_message: message ?? 'UltraProbe blocked this action.',
    agent_message: message ?? 'UltraProbe blocked this action.',
  })
}

function defaultScanPath(path: string): SupplyReport {
  return scanSupply(path, { external: false })
}

function defaultScanRules(path: string): SupplyReport {
  return scanAgentRules(path)
}

function scanForPath(
  path: string,
  scanPath: (path: string) => SupplyReport,
  scanRules: (path: string) => SupplyReport,
): SupplyReport {
  if (isAgentInstructionPath(path) && !isSkillPathOnly(path)) return scanRules(path)
  return scanPath(isSkillOrMcpScanTarget(path))
}

function isSkillPathOnly(path: string): boolean {
  const name = basename(path.replace(/\\/g, '/'))
  return name === 'SKILL.md'
}

function isSkillOrMcpScanTarget(path: string): string {
  return scanTargetFor(path)
}

async function defaultScanPackage(spec: string, http?: RegistryHttp): Promise<SupplyReport> {
  return scanPublishedPackage(spec, { http, external: false })
}

function scanProposedFile(
  filePath: string,
  content: string,
  scanPath: (path: string) => SupplyReport,
  scanRules: (path: string) => SupplyReport,
): SupplyReport {
  const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-hook-'))
  try {
    if (isAgentInstructionPath(filePath) && basename(filePath.replace(/\\/g, '/')) !== 'SKILL.md') {
      const rel = instructionTempRelPath(filePath)
      const target = join(dir, rel)
      mkdirSync(dirname(target), { recursive: true })
      writeFileSync(target, content, 'utf8')
      return scanRules(target)
    }
    const name = basename(filePath) || 'SKILL.md'
    const target = join(dir, name)
    writeFileSync(target, content, 'utf8')
    return scanPath(name === 'SKILL.md' ? dir : target)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function applyEdit(original: string, oldString: string, newString: string, replaceAll: boolean): string {
  if (replaceAll) return original.split(oldString).join(newString)
  const at = original.indexOf(oldString)
  if (at === -1) return original
  return original.slice(0, at) + newString + original.slice(at + oldString.length)
}

async function scanPackages(
  specs: string[],
  scanPackage: (spec: string) => Promise<SupplyReport>,
): Promise<{ blocked?: string; warning?: string }> {
  for (const spec of specs) {
    try {
      const report = await scanPackage(spec)
      if (supplyGateFailed(report, 'high')) return { blocked: findingReason(report, spec) }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err)
      return { warning: `${FAIL_OPEN} (${spec}: ${message})` }
    }
  }
  return {}
}

function scanSkillPath(
  path: string,
  scanPath: (path: string) => SupplyReport,
  scanRules: (path: string) => SupplyReport,
): { blocked?: string; warning?: string } {
  try {
    const target = existsSync(path)
      ? (isAgentInstructionPath(path) ? path : scanTargetFor(path))
      : path
    if (!existsSync(target)) return {}
    const report = scanForPath(target, scanPath, scanRules)
    if (supplyGateFailed(report, 'high')) return { blocked: findingReason(report, path) }
    return {}
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    return { warning: `${FAIL_OPEN} (${path}: ${message})` }
  }
}

function commandFromInput(input: Record<string, unknown>): { command: string; tool: string } {
  const tool = String(input.tool_name ?? '')
  const toolInput = asRecord(input.tool_input)
  if (toolInput && typeof toolInput.command === 'string') return { command: toolInput.command, tool }
  if (typeof input.command === 'string') return { command: input.command, tool: tool || 'Shell' }
  return { command: '', tool }
}

function filePathFromInput(input: Record<string, unknown>): string {
  if (typeof input.file_path === 'string') return input.file_path
  const toolInput = asRecord(input.tool_input)
  if (toolInput && typeof toolInput.file_path === 'string') return toolInput.file_path
  return ''
}

export async function runAgentHook(raw: string, options: HookRunOptions = {}): Promise<HookRunResult> {
  let input: Record<string, unknown>
  try {
    const parsed = JSON.parse(raw) as unknown
    const rec = asRecord(parsed)
    if (!rec) return failOpenResult('claude-code', 'PreToolUse', 'Hook input was not a JSON object')
    input = rec
  } catch {
    return failOpenResult(options.agent ?? 'claude-code', 'PreToolUse', 'Hook input was not valid JSON')
  }

  const agent = detectAgent(input, options.agent)
  const eventName = String(input.hook_event_name ?? '')
  const scanPath = options.scanPath ?? defaultScanPath
  const scanRules = options.scanRules ?? defaultScanRules
  const scanPackage = options.scanPackage ?? ((spec: string) => defaultScanPackage(spec, options.http))

  try {
    if (agent === 'cursor') return await runCursor(input, eventName, scanPath, scanRules, scanPackage)
    return await runClaudeLike(agent, input, eventName, scanPath, scanRules, scanPackage)
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    return failOpenResult(agent, eventName, message)
  }
}

function failOpenResult(agent: HookAgent, eventName: string, detail: string): HookRunResult {
  const message = `${FAIL_OPEN} (${detail})`
  if (agent === 'cursor') return cursorDecision(true, message)
  if (eventName === 'ConfigChange' || eventName === 'FileChanged') return claudeWarn(eventName, message)
  return claudeWarn(eventName || 'PreToolUse', message)
}

function scanWriteOrEdit(
  path: string,
  tool: string,
  toolInput: Record<string, unknown>,
  scanPath: (path: string) => SupplyReport,
  scanRules: (path: string) => SupplyReport,
): SupplyReport | null {
  if (tool === 'Write' && typeof toolInput.content === 'string') {
    return scanProposedFile(path, toolInput.content, scanPath, scanRules)
  }
  if (tool === 'Edit' && typeof toolInput.old_string === 'string' && typeof toolInput.new_string === 'string') {
    const original = existsSync(path) ? readFileSync(path, 'utf8') : ''
    const next = applyEdit(original, toolInput.old_string, toolInput.new_string, toolInput.replace_all === true)
    return scanProposedFile(path, next, scanPath, scanRules)
  }
  if (existsSync(path)) {
    const target = isAgentInstructionPath(path) ? path : scanTargetFor(path)
    return scanForPath(target, scanPath, scanRules)
  }
  return null
}

function scanApplyPatch(
  command: string,
  scanPath: (path: string) => SupplyReport,
  scanRules: (path: string) => SupplyReport,
): SupplyReport | null {
  let blocked: SupplyReport | null = null
  for (const file of filesFromApplyPatch(command)) {
    if (!isHookScanPath(file.path)) continue
    const report = file.content
      ? scanProposedFile(file.path, file.content, scanPath, scanRules)
      : (existsSync(file.path) ? scanForPath(file.path, scanPath, scanRules) : null)
    if (report && supplyGateFailed(report, 'high')) return report
    if (report) blocked = report
  }
  return blocked
}

async function runClaudeLike(
  agent: HookAgent,
  input: Record<string, unknown>,
  eventName: string,
  scanPath: (path: string) => SupplyReport,
  scanRules: (path: string) => SupplyReport,
  scanPackage: (spec: string) => Promise<SupplyReport>,
): Promise<HookRunResult> {
  if (eventName === 'PreToolUse' || eventName === '') {
    const tool = String(input.tool_name ?? '')
    if (tool === 'Bash' || tool === 'PowerShell' || tool === 'Shell' || tool === '') {
      const { command } = commandFromInput(input)
      if (command) {
        const shell = shellForTool(tool)
        const targets = detectPackageInstalls(command, shell)
        if (targets.length === 0) {
          // Also try cmd parsing on Windows-style npm.cmd lines that Bash parsing still accepts.
          const cmdTargets = shell === 'bash' ? detectPackageInstalls(command, 'cmd') : []
          const psTargets = shell === 'bash' ? detectPackageInstalls(command, 'powershell') : []
          const extra = [...cmdTargets, ...psTargets]
          if (extra.length === 0) return agent === 'cursor' ? cursorDecision(true) : claudePass()
          const outcome = await scanPackages(extra.map(t => t.spec), scanPackage)
          return decideClaude(agent, eventName || 'PreToolUse', outcome)
        }
        const outcome = await scanPackages(targets.map(t => t.spec), scanPackage)
        return decideClaude(agent, eventName || 'PreToolUse', outcome)
      }
    }

    if (tool === 'Write' || tool === 'Edit' || tool === 'apply_patch') {
      const toolInput = asRecord(input.tool_input) ?? {}
      try {
        if (tool === 'apply_patch' && typeof toolInput.command === 'string') {
          const patched = scanApplyPatch(toolInput.command, scanPath, scanRules)
          if (patched && supplyGateFailed(patched, 'high')) {
            return claudeDeny(findingReason(patched, 'apply_patch'))
          }
        }
        const path = filePathFromInput(input)
        if (!path || !isHookScanPath(path)) return claudePass()
        const report = scanWriteOrEdit(path, tool, toolInput, scanPath, scanRules)
        if (report && supplyGateFailed(report, 'high')) {
          return claudeDeny(findingReason(report, path))
        }
        return claudePass()
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err)
        return claudeWarn('PreToolUse', `${FAIL_OPEN} (${message})`)
      }
    }
    return claudePass()
  }

  if (eventName === 'ConfigChange' || eventName === 'FileChanged') {
    const path = typeof input.file_path === 'string' ? input.file_path : ''
    if (!path || (!isHookScanPath(path) && String(input.source ?? '') !== 'skills')) {
      return claudePass()
    }
    const scanAt = path && existsSync(path) ? path : path
    const outcome = scanAt ? scanSkillPath(scanAt, scanPath, scanRules) : {}
    if (outcome.warning) return claudeWarn(eventName, outcome.warning)
    if (outcome.blocked) {
      if (eventName === 'ConfigChange') {
        return json({ decision: 'block', reason: outcome.blocked, systemMessage: outcome.blocked })
      }
      return claudeWarn(eventName, outcome.blocked)
    }
    return claudePass()
  }

  return claudePass()
}

function decideClaude(agent: HookAgent, eventName: string, outcome: { blocked?: string; warning?: string }): HookRunResult {
  if (agent === 'cursor') {
    if (outcome.blocked) return cursorDecision(false, outcome.blocked)
    if (outcome.warning) return cursorDecision(true, outcome.warning)
    return cursorDecision(true)
  }
  if (outcome.blocked) return claudeDeny(outcome.blocked)
  if (outcome.warning) return claudeWarn(eventName, outcome.warning)
  return claudePass()
}

async function runCursor(
  input: Record<string, unknown>,
  eventName: string,
  scanPath: (path: string) => SupplyReport,
  scanRules: (path: string) => SupplyReport,
  scanPackage: (spec: string) => Promise<SupplyReport>,
): Promise<HookRunResult> {
  if (eventName === 'afterFileEdit') {
    const path = typeof input.file_path === 'string' ? input.file_path : ''
    if (!path || !isHookScanPath(path)) return json({})
    const outcome = scanSkillPath(path, scanPath, scanRules)
    if (outcome.warning) return json({ user_message: outcome.warning })
    if (outcome.blocked) return json({ user_message: outcome.blocked, agent_message: outcome.blocked })
    return json({})
  }

  const { command, tool } = commandFromInput(input)
  if (!command) return cursorDecision(true)
  const shell = shellForTool(tool === 'Shell' ? 'Bash' : tool)
  let targets = detectPackageInstalls(command, shell)
  if (targets.length === 0) targets = detectPackageInstalls(command, 'powershell')
  if (targets.length === 0) targets = detectPackageInstalls(command, 'cmd')
  if (targets.length === 0) return cursorDecision(true)
  const outcome = await scanPackages(targets.map(t => t.spec), scanPackage)
  return decideClaude('cursor', eventName, outcome)
}

export async function hookMain(stdin: string, options: HookRunOptions = {}): Promise<void> {
  const result = await runAgentHook(stdin, options)
  if (result.stdout) process.stdout.write(result.stdout)
  if (result.stderr) process.stderr.write(result.stderr)
  process.exit(result.exitCode)
}
