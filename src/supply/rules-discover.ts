/**
 * ultraprobe — find agent instruction files under a path
 * Names come from each tool's documented locations. Reads files only.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join, relative, resolve, sep } from 'node:path'
import { HARD_FILE_BYTES, MAX_FILE_BYTES, type DiscoveredFile } from './discover.js'

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'vendor', 'dist', 'coverage', '__pycache__', '.venv', 'venv',
  '.tox', '.mypy_cache', 'bower_components',
])

export interface RulesDiscovery {
  root: string
  files: DiscoveredFile[]
}

function posix(path: string): string {
  return path.replace(/\\/g, '/')
}

/**
 * True for documented agent instruction filenames.
 * Sources: agents.md, Claude Code memory/directory docs, Cursor rules,
 * GitHub Copilot custom instructions, Gemini CLI GEMINI.md, Windsurf/Devin
 * rules, Cline rules.
 */
export function isAgentInstructionFile(relPath: string): boolean {
  const path = posix(relPath).replace(/^\.\//, '')
  const name = basename(path)
  const lower = name.toLowerCase()
  const lowerPath = path.toLowerCase()

  if (lower === 'agents.md' || lower === 'agents.override.md' || lower === 'agents.local.md') return true
  if (lower === 'claude.md' || lower === 'claude.local.md') return true
  if (lower === 'gemini.md') return true
  if (name === '.cursorrules' || name === '.windsurfrules' || name === '.clinerules') return true
  if (lowerPath === '.github/copilot-instructions.md' || lowerPath.endsWith('/.github/copilot-instructions.md')) return true
  if (/(?:^|\/)\.github\/instructions\/.+\.instructions\.md$/i.test(path)) return true
  if (/(?:^|\/)\.cursor\/rules\/.+\.mdc$/i.test(path)) return true
  if (/(?:^|\/)\.claude\/(?:commands|agents|rules)\/.+\.md$/i.test(path)) return true
  if (/(?:^|\/)\.(?:windsurf|devin)\/rules\/.+\.md$/i.test(path)) return true
  if (/(?:^|\/)\.clinerules\/.+\.md$/i.test(path)) return true
  if (/(?:^|\/)\.cline\/rules\/.+\.md$/i.test(path)) return true
  return false
}

function readDiscovered(abs: string, rel: string): DiscoveredFile | null {
  try {
    const st = statSync(abs)
    if (!st.isFile()) return null
    if (st.size > HARD_FILE_BYTES) {
      return { path: rel, abs, text: '', oversized: true, unscanned: true }
    }
    const buf = readFileSync(abs)
    if (buf.includes(0)) return null
    return {
      path: rel,
      abs,
      text: buf.toString('utf8'),
      oversized: st.size > MAX_FILE_BYTES,
    }
  } catch {
    return null
  }
}

function walk(absDir: string, scanRoot: string, files: DiscoveredFile[]): void {
  let entries
  try {
    entries = readdirSync(absDir, { withFileTypes: true })
  } catch {
    return
  }
  for (const entry of entries) {
    const abs = join(absDir, entry.name)
    if (entry.isSymbolicLink()) continue
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name.toLowerCase())) continue
      walk(abs, scanRoot, files)
      continue
    }
    if (!entry.isFile()) continue
    const rel = relative(scanRoot, abs).split(sep).join('/') || basename(abs)
    if (!isAgentInstructionFile(rel)) continue
    const file = readDiscovered(abs, rel)
    if (file) files.push(file)
  }
}

/**
 * Discover agent instruction files under `inputPath`.
 * Report paths are relative to the scan root when it is a directory, or the file name when it is a file.
 */
export function discoverAgentRules(inputPath: string): RulesDiscovery {
  const abs = resolve(inputPath)
  let st
  try {
    st = statSync(abs)
  } catch {
    throw new Error(`Path not found: ${inputPath}`)
  }

  const files: DiscoveredFile[] = []
  if (st.isFile()) {
    const file = readDiscovered(abs, basename(abs))
    if (!file) throw new Error(`Cannot read text file: ${inputPath}`)
    files.push(file)
  } else if (st.isDirectory()) {
    walk(abs, abs, files)
  } else {
    throw new Error(`Not a file or directory: ${inputPath}`)
  }

  files.sort((a, b) => a.path.localeCompare(b.path))
  return { root: inputPath, files }
}
