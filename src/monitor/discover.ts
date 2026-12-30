/**
 * ultraprobe — find prompts, skills, MCP configs, and package manifests
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { readdirSync, statSync } from 'node:fs'
import { basename, join, relative } from 'node:path'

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

function walk(root: string, dir: string, acc: DiscoveredFiles): void {
  let entries
  try {
    entries = readdirSync(dir, { withFileTypes: true })
  } catch {
    return
  }
  for (const entry of entries) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue
      walk(root, full, acc)
      continue
    }
    if (!entry.isFile() && !entry.isSymbolicLink()) continue
    try {
      if (!statSync(full).isFile()) continue
    } catch {
      continue
    }
    const rel = relative(root, full) || entry.name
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

/** Discover files the monitor rescans. Paths are relative to `root`. */
export function discoverMonitorFiles(root: string): DiscoveredFiles {
  const acc: DiscoveredFiles = { prompts: [], skills: [], mcp: [], manifests: [] }
  walk(root, root, acc)
  const uniq = (list: string[]) => [...new Set(list)].sort()
  return {
    prompts: uniq(acc.prompts),
    skills: uniq(acc.skills),
    mcp: uniq(acc.mcp),
    manifests: uniq(acc.manifests),
  }
}
