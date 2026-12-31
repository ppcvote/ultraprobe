/**
 * ultraprobe hooks — recognize skill, MCP config, and agent instruction paths.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { basename, dirname } from 'node:path'
import { isAgentInstructionFile } from '../supply/rules-discover.js'
import { isActionManifest, isWorkflowFile } from '../supply/workflows-discover.js'

export function normalizePath(path: string): string {
  return path.replace(/\\/g, '/')
}

export function isSkillOrMcpPath(path: string): boolean {
  if (!path) return false
  const norm = normalizePath(path)
  const name = basename(norm)
  if (name === 'SKILL.md' || name === '.mcp.json' || name === 'mcp.json') return true
  if (/(^|\/)\.claude\/skills(\/|$)/i.test(norm)) return true
  return false
}

/** True for the same documented instruction names as `ultraprobe supply --rules`. */
export function isAgentInstructionPath(path: string): boolean {
  if (!path) return false
  const norm = normalizePath(path).replace(/^\.\//, '')
  if (isAgentInstructionFile(norm)) return true
  // A bare filename such as AGENTS.md is enough when the hook only has a basename.
  return isAgentInstructionFile(basename(norm))
}

/** True for `.github/workflows/*.yml|yaml` and `action.yml` / `action.yaml`. */
export function isWorkflowHookPath(path: string): boolean {
  if (!path) return false
  const norm = normalizePath(path)
  return isWorkflowFile(norm) || isActionManifest(norm)
}

export function isHookScanPath(path: string): boolean {
  return isSkillOrMcpPath(path) || isAgentInstructionPath(path) || isWorkflowHookPath(path)
}

/** Scan a skill folder when the path is SKILL.md; otherwise scan the file itself. */
export function scanTargetFor(path: string): string {
  const norm = normalizePath(path)
  if (basename(norm) === 'SKILL.md') return dirname(path)
  if (/(^|\/)\.claude\/skills\/[^/]+$/i.test(norm)) return path
  return path
}

/**
 * Relative path to write under a temp dir so `--rules` discovery still
 * recognizes nested names such as `.cursor/rules/style.mdc`.
 */
export function instructionTempRelPath(path: string): string {
  const norm = normalizePath(path).replace(/^\.\//, '')
  const markers = [
    '/.cursor/rules/',
    '/.claude/commands/',
    '/.claude/agents/',
    '/.claude/rules/',
    '/.github/instructions/',
    '/.windsurf/rules/',
    '/.devin/rules/',
    '/.clinerules/',
    '/.cline/rules/',
    '/.github/copilot-instructions.md',
  ]
  const hay = (norm.startsWith('/') ? norm : `/${norm}`).toLowerCase()
  for (const marker of markers) {
    const at = hay.lastIndexOf(marker)
    if (at === -1) continue
    const start = norm.startsWith('/') ? at : Math.max(0, at - 1)
    return norm.slice(start).replace(/^\//, '')
  }
  if (norm.toLowerCase().startsWith('.cursor/rules/')
    || norm.toLowerCase().startsWith('.claude/')
    || norm.toLowerCase().startsWith('.github/')
    || norm.toLowerCase().startsWith('.windsurf/')
    || norm.toLowerCase().startsWith('.devin/')
    || norm.toLowerCase().startsWith('.clinerules/')
    || norm.toLowerCase().startsWith('.cline/')) {
    return norm
  }
  return basename(norm) || 'AGENTS.md'
}

export interface ApplyPatchFile {
  path: string
  content: string
}

/** Pull file paths and added lines out of a Codex apply_patch command. */
export function filesFromApplyPatch(command: string): ApplyPatchFile[] {
  if (typeof command !== 'string' || command.trim() === '') return []
  const files: ApplyPatchFile[] = []
  let current: ApplyPatchFile | null = null
  const added: string[] = []

  const flush = () => {
    if (!current) return
    current.content = added.join('\n')
    files.push(current)
    current = null
    added.length = 0
  }

  for (const raw of command.split(/\r?\n/)) {
    const add = /^\*\*\* (?:Add|Update) File: (.+)$/.exec(raw)
    const del = /^\*\*\* Delete File: (.+)$/.exec(raw)
    const plusPlus = /^\+\+\+ [ab]\/(.+)$/.exec(raw)
    if (add) {
      flush()
      current = { path: add[1].trim(), content: '' }
      continue
    }
    if (del) {
      flush()
      continue
    }
    if (plusPlus && plusPlus[1] !== '/dev/null') {
      flush()
      current = { path: plusPlus[1].trim(), content: '' }
      continue
    }
    if (!current) continue
    if (raw.startsWith('+') && !raw.startsWith('+++')) added.push(raw.slice(1))
  }
  flush()
  return files
}
