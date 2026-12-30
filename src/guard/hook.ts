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

export async function runHook(raw: string, options: GuardOptions & { agent?: GuardAgent } = {}): Promise<HookResult> {
  let input: Record<string, unknown>
  try {
    input = JSON.parse(raw) as Record<string, unknown>
  } catch {
    return failClosed(options, 'Hook input was not valid JSON')
  }
  if (!input || typeof input !== 'object') return failClosed(options, 'Hook input was not a JSON object')

  const event = eventFromHook(input)
  const decision = await evaluateGuard(event, options)
  const agent = detectAgent(input, options.agent)
  const eventName = String(input.hook_event_name ?? '')
  const policy = options.policy ?? loadPolicy({ cwd: event.cwd, home: options.home, path: options.policyPath, mode: options.mode })
  return formatHook(agent, eventName, decision, policy)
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

function failClosed(options: GuardOptions, message: string): HookResult {
  const enforce = options.mode === 'enforce' || options.policy?.mode === 'enforce'
  if (!enforce) return { stdout: '', stderr: `${message}\n`, exitCode: 0 }
  return {
    stdout: `${JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: message,
      },
    })}\n`,
    stderr: '',
    exitCode: 0,
  }
}

export async function hookMain(stdin: string, options: GuardOptions & { agent?: GuardAgent } = {}): Promise<void> {
  const result = await runHook(stdin, options)
  if (result.stdout) process.stdout.write(result.stdout)
  if (result.stderr) process.stderr.write(result.stderr)
  process.exit(result.exitCode)
}
