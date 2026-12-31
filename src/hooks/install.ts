/**
 * ultraprobe hooks — merge Claude Code settings without deleting existing hooks.
 * Default is a dry run. Pass yes: true to write. A backup is written first.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { claudeCodeSnippet, HOOK_COMMAND } from './snippet.js'

export interface InstallOptions {
  project?: boolean
  user?: boolean
  yes?: boolean
  cwd?: string
  home?: string
}

export interface InstallResult {
  path: string
  backupPath: string | null
  dryRun: boolean
  changed: boolean
  diff: string
  wrote: boolean
}

const MARKER = HOOK_COMMAND['claude-code']

export function settingsPath(options: InstallOptions = {}): string {
  const cwd = options.cwd ?? process.cwd()
  const home = options.home ?? homedir()
  if (options.user && options.project) {
    throw new Error('Pass only one of --project or --user.')
  }
  if (options.user) return join(home, '.claude', 'settings.json')
  return join(cwd, '.claude', 'settings.json')
}

function readSettings(path: string): Record<string, unknown> {
  if (!existsSync(path)) return {}
  const text = readFileSync(path, 'utf8')
  if (text.trim() === '') return {}
  const parsed = JSON.parse(text) as unknown
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${path} is not a JSON object.`)
  }
  return parsed as Record<string, unknown>
}

function pretty(value: unknown): string {
  return `${JSON.stringify(value, null, 2)}\n`
}

export function unifiedDiff(before: string, after: string, path: string): string {
  if (before === after) return `No changes to ${path}\n`
  const a = before.split('\n')
  const b = after.split('\n')
  const lines = [`--- ${path}`, `+++ ${path}`]
  const max = Math.max(a.length, b.length)
  for (let i = 0; i < max; i++) {
    if (a[i] === b[i]) {
      if (a[i] !== undefined) lines.push(` ${a[i]}`)
      continue
    }
    if (a[i] !== undefined) lines.push(`-${a[i]}`)
    if (b[i] !== undefined) lines.push(`+${b[i]}`)
  }
  return `${lines.join('\n')}\n`
}

function handlerCommand(handler: unknown): string {
  if (!handler || typeof handler !== 'object') return ''
  const rec = handler as Record<string, unknown>
  if (typeof rec.command === 'string') return rec.command
  return ''
}

function isOurHandler(handler: unknown): boolean {
  return handlerCommand(handler) === MARKER
}

function isOurGroup(group: unknown): boolean {
  if (!group || typeof group !== 'object') return false
  const hooks = (group as { hooks?: unknown }).hooks
  return Array.isArray(hooks) && hooks.some(isOurHandler)
}

function mergeClaude(current: Record<string, unknown>): Record<string, unknown> {
  const snippet = claudeCodeSnippet()
  const out = { ...current }
  const src = (snippet.hooks ?? {}) as Record<string, unknown[]>
  const dst = { ...((out.hooks as Record<string, unknown[]>) ?? {}) }
  for (const [event, groups] of Object.entries(src)) {
    const existing = Array.isArray(dst[event]) ? [...dst[event]] : []
    for (const group of groups) {
      if (alreadyPresent(existing, group)) continue
      const upgraded = (event === 'FileChanged' || event === 'PreToolUse') && upgradeOurMatcher(existing, group, event)
      if (!upgraded) existing.push(group)
    }
    dst[event] = existing
  }
  out.hooks = dst
  return out
}

function alreadyPresent(groups: unknown[], group: unknown): boolean {
  const needle = JSON.stringify(group)
  if (groups.some(item => JSON.stringify(item) === needle)) return true
  // Treat an existing UltraProbe handler for the same event+matcher as present.
  const want = group as { matcher?: string; hooks?: unknown[] }
  return groups.some(item => {
    if (!item || typeof item !== 'object') return false
    const got = item as { matcher?: string; hooks?: unknown[] }
    if ((got.matcher ?? '') !== (want.matcher ?? '')) return false
    return Array.isArray(got.hooks) && got.hooks.some(isOurHandler)
  })
}

/** Keep one UltraProbe group per event when a matcher grows, so install stays idempotent. */
function upgradeOurMatcher(groups: unknown[], group: unknown, event: string): boolean {
  const want = group as { matcher?: string; hooks?: unknown[] }
  for (let i = 0; i < groups.length; i++) {
    const item = groups[i]
    if (!item || typeof item !== 'object') continue
    const got = item as { matcher?: string; hooks?: unknown[] }
    if (!Array.isArray(got.hooks) || !got.hooks.some(isOurHandler)) continue
    if ((got.matcher ?? '') === (want.matcher ?? '')) return true
    if (event === 'FileChanged' && (got.matcher ?? '').includes('SKILL.md')) {
      groups[i] = { ...got, matcher: want.matcher, hooks: want.hooks ?? got.hooks }
      return true
    }
    if (event === 'PreToolUse' && (got.matcher ?? '').includes('Write') && (want.matcher ?? '').includes('Write')) {
      groups[i] = { ...got, matcher: want.matcher, hooks: want.hooks ?? got.hooks }
      return true
    }
  }
  return false
}

function stripClaude(current: Record<string, unknown>): Record<string, unknown> {
  const out = { ...current }
  const hooks = out.hooks
  if (!hooks || typeof hooks !== 'object' || Array.isArray(hooks)) return out
  const next: Record<string, unknown> = {}
  for (const [event, groups] of Object.entries(hooks as Record<string, unknown>)) {
    if (!Array.isArray(groups)) {
      next[event] = groups
      continue
    }
    const kept = groups.flatMap(group => {
      if (!group || typeof group !== 'object') return [group]
      const rec = group as { hooks?: unknown[] }
      if (!Array.isArray(rec.hooks)) return isOurGroup(group) ? [] : [group]
      const handlers = rec.hooks.filter(h => !isOurHandler(h))
      if (handlers.length === 0 && rec.hooks.some(isOurHandler)) return []
      if (handlers.length === rec.hooks.length) return [group]
      return [{ ...rec, hooks: handlers }]
    })
    if (kept.length > 0) next[event] = kept
  }
  if (Object.keys(next).length === 0) delete out.hooks
  else out.hooks = next
  return out
}

function backupPathFor(path: string): string {
  return `${path}.ultraprobe-bak`
}

export function planInstall(options: InstallOptions = {}): InstallResult {
  const path = settingsPath(options)
  const current = readSettings(path)
  const merged = mergeClaude(current)
  const before = existsSync(path) ? pretty(current) : ''
  const after = pretty(merged)
  const changed = before !== after
  return {
    path,
    backupPath: existsSync(path) ? backupPathFor(path) : null,
    dryRun: options.yes !== true,
    changed,
    diff: unifiedDiff(before || '{}\n', after, path),
    wrote: false,
  }
}

export function applyInstall(options: InstallOptions = {}): InstallResult {
  const plan = planInstall(options)
  if (options.yes !== true) return plan
  mkdirSync(dirname(plan.path), { recursive: true })
  if (existsSync(plan.path) && plan.backupPath) {
    copyFileSync(plan.path, plan.backupPath)
  }
  if (plan.changed) {
    const current = readSettings(plan.path)
    writeFileSync(plan.path, pretty(mergeClaude(current)), 'utf8')
  }
  return { ...plan, dryRun: false, wrote: plan.changed }
}

export function planUninstall(options: InstallOptions = {}): InstallResult {
  const path = settingsPath(options)
  if (!existsSync(path)) {
    return { path, backupPath: null, dryRun: options.yes !== true, changed: false, diff: `No settings file at ${path}\n`, wrote: false }
  }
  const current = readSettings(path)
  const stripped = stripClaude(current)
  const before = pretty(current)
  const after = pretty(stripped)
  return {
    path,
    backupPath: backupPathFor(path),
    dryRun: options.yes !== true,
    changed: before !== after,
    diff: unifiedDiff(before, after, path),
    wrote: false,
  }
}

export function applyUninstall(options: InstallOptions = {}): InstallResult {
  const plan = planUninstall(options)
  if (options.yes !== true) return plan
  if (!existsSync(plan.path) || !plan.changed) return { ...plan, dryRun: false, wrote: false }
  if (plan.backupPath) copyFileSync(plan.path, plan.backupPath)
  const stripped = stripClaude(readSettings(plan.path))
  writeFileSync(plan.path, pretty(stripped), 'utf8')
  return { ...plan, dryRun: false, wrote: true }
}

export function formatInstallReport(result: InstallResult, action: 'install' | 'uninstall'): string {
  const lines = [
    `UltraProbe hooks ${action}`,
    `Settings: ${result.path}`,
    result.dryRun ? 'Dry run: pass --yes to write.' : (result.wrote ? 'Wrote settings.' : 'No write needed.'),
  ]
  if (result.backupPath) {
    lines.push(result.dryRun ? `Backup would be: ${result.backupPath}` : `Backup: ${result.backupPath}`)
  }
  lines.push('')
  lines.push(result.diff.trimEnd())
  lines.push('')
  return lines.join('\n')
}
