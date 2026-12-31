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
import { scanWorkflowContent } from '../supply/workflows-scan.js'
import type { RegistryHttp } from '../supply/registry.js'
import type { SupplyReport } from '../supply/types.js'
import { detectPackageInstalls } from './detect.js'
import {
  filePathFromToolInput, isFileWriteTool, previousContentFromEdits, proposedContentFromTool,
  proposedFilesFromApplyPatch,
} from './content.js'
import {
  instructionTempRelPath, isAgentInstructionPath, isHookScanPath, isWorkflowHookPath, scanTargetFor,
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
  scanWorkflows?: (path: string, content: string, baseText?: string) => SupplyReport
}

const FAIL_OPEN = 'UltraProbe could not finish the supply check. The action was allowed. Review the skill, MCP config, instruction file, workflow file, or package yourself.'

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

function warningReason(report: SupplyReport, label: string): string | undefined {
  const hits = report.findings.filter(f => f.severity === 'medium' || f.severity === 'low' || f.severity === 'note')
  if (hits.length === 0) return undefined
  const top = hits[0]!
  return `UltraProbe warning for ${label}: ${top.severity} ${top.ruleId}: ${top.title.en}`
}

function outcomeFromReport(report: SupplyReport, label: string, warnBelowHigh: boolean): { blocked?: string; warning?: string } {
  if (supplyGateFailed(report, 'high')) return { blocked: findingReason(report, label) }
  if (warnBelowHigh) {
    const warning = warningReason(report, label)
    if (warning) return { warning }
  }
  return {}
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

function defaultScanWorkflows(path: string, content: string, baseText?: string): SupplyReport {
  return scanWorkflowContent(path, content, baseText)
}

type ScanWorkflowsFn = (path: string, content: string, baseText?: string) => SupplyReport

interface FileScanners {
  scanPath: (path: string) => SupplyReport
  scanRules: (path: string) => SupplyReport
  scanWorkflows: ScanWorkflowsFn
}

function scanForPath(
  path: string,
  scanners: FileScanners,
): SupplyReport {
  if (isWorkflowHookPath(path)) {
    const content = existsSync(path) ? readFileSync(path, 'utf8') : ''
    return scanners.scanWorkflows(path, content)
  }
  if (isAgentInstructionPath(path) && !isSkillPathOnly(path)) return scanners.scanRules(path)
  return scanners.scanPath(isSkillOrMcpScanTarget(path))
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
  scanners: FileScanners,
  baseText?: string,
): SupplyReport {
  if (isWorkflowHookPath(filePath)) {
    return scanners.scanWorkflows(filePath, content, baseText)
  }
  const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-hook-'))
  try {
    if (isAgentInstructionPath(filePath) && basename(filePath.replace(/\\/g, '/')) !== 'SKILL.md') {
      const rel = instructionTempRelPath(filePath)
      const target = join(dir, rel)
      mkdirSync(dirname(target), { recursive: true })
      writeFileSync(target, content, 'utf8')
      return scanners.scanRules(target)
    }
    const name = basename(filePath) || 'SKILL.md'
    const target = join(dir, name)
    writeFileSync(target, content, 'utf8')
    return scanners.scanPath(name === 'SKILL.md' ? dir : target)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function onDiskText(path: string): string | undefined {
  if (!existsSync(path)) return undefined
  return readFileSync(path, 'utf8')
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
  scanners: FileScanners,
  baseText?: string,
): { blocked?: string; warning?: string } {
  try {
    if (isWorkflowHookPath(path)) {
      if (!existsSync(path)) return {}
      const content = readFileSync(path, 'utf8')
      const report = scanProposedFile(path, content, scanners, baseText)
      return outcomeFromReport(report, path, true)
    }
    const target = existsSync(path)
      ? (isAgentInstructionPath(path) ? path : scanTargetFor(path))
      : path
    if (!existsSync(target)) return {}
    const report = scanForPath(target, scanners)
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
  return filePathFromToolInput(input)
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
  const scanners: FileScanners = {
    scanPath: options.scanPath ?? defaultScanPath,
    scanRules: options.scanRules ?? defaultScanRules,
    scanWorkflows: options.scanWorkflows ?? defaultScanWorkflows,
  }
  const scanPackage = options.scanPackage ?? ((spec: string) => defaultScanPackage(spec, options.http))

  try {
    if (agent === 'cursor') return await runCursor(input, eventName, scanners, scanPackage)
    return await runClaudeLike(agent, input, eventName, scanners, scanPackage)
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
  scanners: FileScanners,
): SupplyReport | null {
  const proposed = proposedContentFromTool(path, tool, toolInput)
  if (proposed !== null) {
    const baseText = isWorkflowHookPath(path) ? onDiskText(path) : undefined
    return scanProposedFile(path, proposed, scanners, baseText)
  }
  if (existsSync(path)) {
    if (isWorkflowHookPath(path)) {
      return scanProposedFile(path, readFileSync(path, 'utf8'), scanners, onDiskText(path))
    }
    const target = isAgentInstructionPath(path) ? path : scanTargetFor(path)
    return scanForPath(target, scanners)
  }
  return null
}

function scanApplyPatch(
  command: string,
  scanners: FileScanners,
): { blocked?: string; warning?: string } {
  let warning: string | undefined
  for (const file of proposedFilesFromApplyPatch(command)) {
    if (!isHookScanPath(file.path)) continue
    const baseText = isWorkflowHookPath(file.path) ? onDiskText(file.path) : undefined
    const report = file.content
      ? scanProposedFile(file.path, file.content, scanners, baseText)
      : (existsSync(file.path) ? scanForPath(file.path, scanners) : null)
    if (!report) continue
    const outcome = outcomeFromReport(report, file.path, isWorkflowHookPath(file.path))
    if (outcome.blocked) return outcome
    if (outcome.warning) warning = outcome.warning
  }
  return warning ? { warning } : {}
}

function scanFileTool(
  input: Record<string, unknown>,
  scanners: FileScanners,
): { blocked?: string; warning?: string } {
  const tool = String(input.tool_name ?? '')
  const toolInput = asRecord(input.tool_input) ?? {}
  if (tool === 'apply_patch' && typeof toolInput.command === 'string') {
    return scanApplyPatch(toolInput.command, scanners)
  }
  const path = filePathFromInput(input)
  if (!path || !isHookScanPath(path)) return {}
  const report = scanWriteOrEdit(path, tool, toolInput, scanners)
  if (!report) return {}
  return outcomeFromReport(report, path, isWorkflowHookPath(path))
}

async function runClaudeLike(
  agent: HookAgent,
  input: Record<string, unknown>,
  eventName: string,
  scanners: FileScanners,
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

    if (isFileWriteTool(tool) || tool === 'Write' || tool === 'Edit' || tool === 'apply_patch') {
      try {
        return decideClaude(agent, eventName || 'PreToolUse', scanFileTool(input, scanners))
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
    const outcome = scanAt ? scanSkillPath(scanAt, scanners) : {}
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
  scanners: FileScanners,
  scanPackage: (spec: string) => Promise<SupplyReport>,
): Promise<HookRunResult> {
  if (eventName === 'afterFileEdit') {
    const path = filePathFromInput(input)
    if (!path || !isHookScanPath(path)) return json({})
    let baseText: string | undefined
    if (isWorkflowHookPath(path) && existsSync(path)) {
      const current = readFileSync(path, 'utf8')
      const previous = previousContentFromEdits(current, input.edits)
      if (previous !== null) baseText = previous
    }
    const outcome = scanSkillPath(path, scanners, baseText)
    if (outcome.warning) return json({ user_message: outcome.warning })
    if (outcome.blocked) return json({ user_message: outcome.blocked, agent_message: outcome.blocked })
    return json({})
  }

  if (eventName === 'preToolUse') {
    const tool = String(input.tool_name ?? '')
    if (isFileWriteTool(tool)) {
      try {
        return decideClaude('cursor', eventName, scanFileTool(input, scanners))
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err)
        return cursorDecision(true, `${FAIL_OPEN} (${message})`)
      }
    }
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
