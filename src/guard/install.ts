/**
 * ultraprobe guard — print or write hook config snippets.
 * Never edits user config unless --write is passed.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import type { GuardAgent, GuardMode } from './types.js'

export interface InstallOptions {
  agent?: GuardAgent
  mode?: GuardMode
  write?: boolean
  project?: boolean
  command?: string
  cwd?: string
  home?: string
}

export function hookCommand(mode: GuardMode = 'alert', agent: 'claude' | 'codex' = 'claude'): string {
  const modeFlag = mode === 'enforce' ? ' --mode enforce' : ''
  return `ultraprobe guard hook --agent ${agent}${modeFlag}`
}

export function claudeSnippet(mode: GuardMode = 'alert'): Record<string, unknown> {
  const command = hookCommand(mode, 'claude')
  const handler = mode === 'enforce'
    ? { type: 'command', command, timeout: 30, onFailure: 'block' }
    : { type: 'command', command, timeout: 30 }
  return {
    hooks: {
      PreToolUse: [{ matcher: '*', hooks: [handler] }],
      PostToolUse: [{ matcher: '*', hooks: [handler] }],
      UserPromptSubmit: [{ hooks: [handler] }],
    },
  }
}

export function codexSnippet(mode: GuardMode = 'alert'): Record<string, unknown> {
  const command = hookCommand(mode, 'codex')
  const handler = { type: 'command', command, timeout: 30, statusMessage: 'UltraProbe guard' }
  return {
    description: 'UltraProbe guard runtime checks',
    hooks: {
      PreToolUse: [{ matcher: '*', hooks: [handler] }],
      PostToolUse: [{ matcher: '*', hooks: [handler] }],
      UserPromptSubmit: [{ hooks: [handler] }],
    },
  }
}

export function formatInstall(options: InstallOptions = {}): string {
  const mode = options.mode ?? 'alert'
  const agent = options.agent ?? 'auto'
  const parts: string[] = [
    'UltraProbe guard install',
    'Prints hook config. Pass --write to merge it into a settings file.',
    `Mode: ${mode} (alert is the default; enforce blocks matching actions)`,
    '',
  ]
  if (agent === 'auto' || agent === 'claude') {
    parts.push('Claude Code — add to .claude/settings.json or the user Claude settings file:')
    parts.push(JSON.stringify(claudeSnippet(mode), null, 2))
    parts.push('')
  }
  if (agent === 'auto' || agent === 'codex') {
    parts.push('Codex CLI — add to .codex/hooks.json or the user Codex hooks file:')
    parts.push(JSON.stringify(codexSnippet(mode), null, 2))
    parts.push('')
  }
  parts.push('MCP stdio proxy:')
  parts.push('  ultraprobe guard mcp -- <server command>')
  parts.push('')
  return parts.join('\n')
}

export function writeInstall(options: InstallOptions = {}): string[] {
  const mode = options.mode ?? 'alert'
  const agent = options.agent ?? 'auto'
  const cwd = options.cwd ?? process.cwd()
  const home = options.home ?? homedir()
  const written: string[] = []
  if (agent === 'auto' || agent === 'claude') {
    const path = options.project ? join(cwd, '.claude', 'settings.json') : join(home, '.claude', 'settings.json')
    mergeJsonFile(path, claudeSnippet(mode))
    written.push(path)
  }
  if (agent === 'auto' || agent === 'codex') {
    const path = options.project ? join(cwd, '.codex', 'hooks.json') : join(home, '.codex', 'hooks.json')
    mergeJsonFile(path, codexSnippet(mode))
    written.push(path)
  }
  return written
}

function mergeJsonFile(path: string, snippet: Record<string, unknown>): void {
  mkdirSync(dirname(path), { recursive: true })
  const current = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown> : {}
  const merged = mergeHooks(current, snippet)
  writeFileSync(path, `${JSON.stringify(merged, null, 2)}\n`, 'utf8')
}

function mergeHooks(current: Record<string, unknown>, snippet: Record<string, unknown>): Record<string, unknown> {
  const out = { ...current }
  if (typeof snippet.description === 'string' && out.description === undefined) out.description = snippet.description
  const src = (snippet.hooks ?? {}) as Record<string, unknown[]>
  const dst = { ...((out.hooks as Record<string, unknown[]>) ?? {}) }
  for (const [event, groups] of Object.entries(src)) {
    const existing = Array.isArray(dst[event]) ? [...dst[event]] : []
    for (const group of groups) {
      if (!alreadyPresent(existing, group)) existing.push(group)
    }
    dst[event] = existing
  }
  out.hooks = dst
  return out
}

function alreadyPresent(groups: unknown[], group: unknown): boolean {
  const needle = JSON.stringify(group)
  return groups.some(item => JSON.stringify(item) === needle)
}
