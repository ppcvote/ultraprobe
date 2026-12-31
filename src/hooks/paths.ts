/**
 * ultraprobe hooks — recognize skill and MCP config paths.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { basename, dirname } from 'node:path'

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

/** Scan a skill folder when the path is SKILL.md; otherwise scan the file itself. */
export function scanTargetFor(path: string): string {
  const norm = normalizePath(path)
  if (basename(norm) === 'SKILL.md') return dirname(path)
  if (/(^|\/)\.claude\/skills\/[^/]+$/i.test(norm)) return path
  return path
}
