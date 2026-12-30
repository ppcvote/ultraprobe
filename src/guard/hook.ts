/**
 * ultraprobe guard — Claude Code / Codex hook adapter.
 * Reads one JSON object from stdin and writes the agent's decision JSON.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { GuardAgent, GuardDecision, GuardOptions, GuardPolicy } from './types.js'
import { evaluateGuard, eventFromHook, findingSummary } from './engine.js'
import { loadPolicy } from './policy.js'

export interface HookResult {
  stdout: string
  stderr: string
  exitCode: number
}

const KNOWN_EVENTS = new Set(['PreToolUse', 'PostToolUse', 'UserPromptSubmit'])

export function resolveHookMode(options: GuardOptions = {}): GuardPolicy['mode'] {
  const policy = options.policy ?? loadPolicy({
    cwd: options.cwd,
    home: options.home,
    path: options.policyPath,
    mode: options.mode,
  })
  if (options.mode === 'enforce' || policy.mode === 'enforce') return 'enforce'
  if (process.env.ULTRAPROBE_GUARD_MODE === 'enforce') return 'enforce'
  return policy.mode
}

export async function runHook(raw: string, options: GuardOptions & { agent?: GuardAgent } = {}): Promise<HookResult> {
  let mode: GuardPolicy['mode']
  try {
    mode = resolveHookMode(options)
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Policy could not be loaded'
    const enforce = options.mode === 'enforce' || options.policy?.mode === 'enforce' || process.env.ULTRAPROBE_GUARD_MODE === 'enforce'
    return failClosed(enforce ? 'enforce' : 'alert', message)
  }
  let input: Record<string, unknown>
  try {
    input = JSON.parse(raw) as Record<string, unknown>
  } catch {
    return failClosed(mode, 'Hook input was not valid JSON')
  }
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return failClosed(mode, 'Hook input was not a JSON object')
  }
  const eventName = String(input.hook_event_name ?? '')
  if (!KNOWN_EVENTS.has(eventName)) {
    return failClosed(mode, `Unknown hook event: ${eventName || '(missing)'}`)
  }

  try {
    const event = eventFromHook(input)
    const decision = await evaluateGuard(event, options)
    const agent = detectAgent(input, options.agent)
    const policy = options.policy ?? loadPolicy({ cwd: event.cwd, home: options.home, path: options.policyPath, mode: options.mode })
    return formatHook(agent, eventName, decision, policy)
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Guard evaluation failed'
    return failClosed(mode, message, eventName)
  }
}

function detectAgent(input: Record<string, unknown>, requested?: GuardAgent): 'claude' | 'codex' {
  if (requested === 'claude' || requested === 'codex') return requested
  if (typeof input.turn_id === 'string') return 'codex'
  return 'claude'
}

function formatHook(agent: 'claude' | 'codex', eventName: string, decision: GuardDecision, policy: GuardPolicy): HookResult {
  const reason = findingSummary(decision)
  if (decision.action === 'allow') return { stdout: '', stderr: '', exitCode: 0 }

  // Codex cannot return permissionDecision "ask". Enforce is opt-in, so the
  // default maps ask to deny. Policy codexAsk: warn downgrades that mapping.
  const action = decision.action === 'ask' && agent === 'codex' && policy.codexAsk === 'warn'
    ? 'warn'
    : decision.action

  if (action === 'warn') {
    if (eventName === 'PreToolUse') {
      return json({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          additionalContext: reason,
        },
      })
    }
    if (eventName === 'UserPromptSubmit') {
      return json({
        hookSpecificOutput: {
          hookEventName: 'UserPromptSubmit',
          additionalContext: reason,
        },
      })
    }
    return json({
      hookSpecificOutput: {
        hookEventName: eventName || 'PostToolUse',
        additionalContext: reason,
      },
    })
  }

  if (action === 'ask') {
    if (eventName === 'PreToolUse' && agent === 'claude') {
      return json({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'ask',
          permissionDecisionReason: reason,
        },
      })
    }
    // Codex PreToolUse does not support permissionDecision "ask": that shape
    // fails the hook and the tool continues. Deny so the hit is not silent.
    if (eventName === 'PreToolUse') {
      return json({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: `${reason} (Codex cannot ask; enforce is opt-in. Set policy codexAsk: warn to warn instead of deny.)`,
        },
      })
    }
    if (eventName === 'UserPromptSubmit' || eventName === 'PostToolUse') {
      return json({ decision: 'block', reason })
    }
    return { stdout: '', stderr: `${reason}\n`, exitCode: 2 }
  }

  // deny
  if (eventName === 'PreToolUse') {
    return json({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: reason,
      },
    })
  }
  if (eventName === 'UserPromptSubmit' || eventName === 'PostToolUse') {
    return json({ decision: 'block', reason })
  }
  return { stdout: '', stderr: `${reason}\n`, exitCode: 2 }
}

function json(value: unknown): HookResult {
  return { stdout: `${JSON.stringify(value)}\n`, stderr: '', exitCode: 0 }
}

function failClosed(mode: GuardPolicy['mode'], message: string, eventName?: string): HookResult {
  if (mode !== 'enforce') return { stdout: '', stderr: `${message}\n`, exitCode: 0 }
  if (eventName === 'PreToolUse') {
    return {
      stdout: `${JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: message,
        },
      })}\n`,
      stderr: `${message}\n`,
      exitCode: 2,
    }
  }
  if (eventName === 'UserPromptSubmit' || eventName === 'PostToolUse') {
    return {
      stdout: `${JSON.stringify({ decision: 'block', reason: message })}\n`,
      stderr: `${message}\n`,
      exitCode: 2,
    }
  }
  return { stdout: '', stderr: `${message}\n`, exitCode: 2 }
}

export async function hookMain(stdin: string, options: GuardOptions & { agent?: GuardAgent } = {}): Promise<void> {
  const result = await runHook(stdin, options)
  if (result.stdout) process.stdout.write(result.stdout)
  if (result.stderr) process.stderr.write(result.stderr)
  process.exit(result.exitCode)
}
