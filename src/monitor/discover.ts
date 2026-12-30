/**
 * ultraprobe — find prompts, skills, MCP configs, and package manifests
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { lstatSync, readdirSync, realpathSync } from 'node:fs'
import { basename, join, relative, resolve, sep } from 'node:path'
import { isExcluded } from './exclude.js'

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'coverage', '.ultraprobe'])

const PROMPT_NAMES = /(?:^|[._-])(?:prompt|system)(?:[._-]|$)/i
const MCP_NAMES = /^(?:mcp\.json|\.mcp\.json|mcp-config\.json|claude_desktop_config\.json)$/i
const MANIFEST_NAMES = /^(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|requirements.*\.txt|pyproject\.toml|Pipfile|Pipfile\.lock|poetry\.lock)$/i

export interface DiscoveredFiles {
  prompts: string[]
  skills: string[]
  mcp: string[]
  manifests: string[]
}

function insideRoot(rootReal: string, target: string): boolean {
  let real: string
  try {
    real = realpathSync(target)
  } catch {
    return false
  }
  const rel = relative(rootReal, real)
  return rel === '' || (!rel.startsWith(`..${sep}`) && rel !== '..' && !resolve(rootReal, rel).startsWith(`..${sep}`))
}

function walk(root: string, rootReal: string, dir: string, acc: DiscoveredFiles, exclude: string[]): void {
  let entries
  try {
    entries = readdirSync(dir, { withFileTypes: true })
  } catch {
    return
  }
  for (const entry of entries) {
    const full = join(dir, entry.name)
    let stat
    try {
      stat = lstatSync(full)
    } catch {
      continue
    }
    if (stat.isSymbolicLink()) continue
    const rel = relative(root, full) || entry.name
    if (isExcluded(rel, exclude)) continue
    if (stat.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue
      if (!insideRoot(rootReal, full)) continue
      walk(root, rootReal, full, acc, exclude)
      continue
    }
    if (!stat.isFile()) continue
    if (!insideRoot(rootReal, full)) continue
    const name = basename(full)
    if (name === 'SKILL.md' || /(?:^|\/)skills\//.test(rel.replace(/\\/g, '/'))) acc.skills.push(rel)
    if (MCP_NAMES.test(name) || rel.replace(/\\/g, '/').endsWith('.cursor/mcp.json')) acc.mcp.push(rel)
    if (MANIFEST_NAMES.test(name)) acc.manifests.push(rel)
    if (
      PROMPT_NAMES.test(name)
      || name === 'AGENTS.md'
      || name === 'CLAUDE.md'
      || name === 'SKILL.md'
    ) acc.prompts.push(rel)
  }
}

/** Discover files the monitor rescans. Paths are relative to `root`. Symlinks are skipped. */
export function discoverMonitorFiles(root: string, exclude: string[] = []): DiscoveredFiles {
  const acc: DiscoveredFiles = { prompts: [], skills: [], mcp: [], manifests: [] }
  const rootReal = realpathSync(root)
  walk(root, rootReal, root, acc, exclude)
  const uniq = (list: string[]) => [...new Set(list)].sort()
  return {
    prompts: uniq(acc.prompts),
    skills: uniq(acc.skills),
    mcp: uniq(acc.mcp),
    manifests: uniq(acc.manifests),
  }
}
