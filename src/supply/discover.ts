/**
 * ultraprobe — find agent supply-chain artifacts under a path
 * Skills (SKILL.md and sibling scripts), MCP configs and server source,
 * and npm / PyPI package folders. Reads files only; never executes them.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, dirname, extname, join, relative, resolve, sep } from 'node:path'
import type { ArtifactKind, SupplyItem } from './types.js'

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'dist', 'coverage', '__pycache__', '.venv', 'venv', '.tox', '.mypy_cache',
])

const TEXT_EXT = new Set([
  '.md', '.txt', '.json', '.yml', '.yaml', '.js', '.mjs', '.cjs', '.ts', '.tsx',
  '.py', '.sh', '.bash', '.zsh', '.ps1', '.toml', '.cfg', '.ini', '.env',
])

const TEXT_NAMES = new Set([
  'SKILL.md', 'Dockerfile', 'Makefile', 'package.json', 'package-lock.json',
  'pyproject.toml', 'setup.py', 'setup.cfg', 'requirements.txt', 'Pipfile',
  '.env', '.npmrc', 'mcp.json',
])

const MAX_FILE_BYTES = 1_000_000

export interface DiscoveredFile {
  /** Path as stored in reports: relative to the scan root's parent when the root is a file, else relative to cwd-style scan root. */
  path: string
  abs: string
  text: string
}

export interface Discovery {
  root: string
  items: SupplyItem[]
  files: DiscoveredFile[]
}

function isTextName(name: string): boolean {
  if (TEXT_NAMES.has(name)) return true
  if (name.startsWith('.env')) return true
  return TEXT_EXT.has(extname(name).toLowerCase())
}

function readText(abs: string): string | null {
  try {
    const st = statSync(abs)
    if (!st.isFile() || st.size > MAX_FILE_BYTES) return null
    const buf = readFileSync(abs)
    if (buf.includes(0)) return null
    return buf.toString('utf8')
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
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue
      walk(abs, scanRoot, files)
      continue
    }
    if (!entry.isFile() || !isTextName(entry.name)) continue
    const text = readText(abs)
    if (text === null) continue
    files.push({ path: relative(scanRoot, abs).split(sep).join('/') || basename(abs), abs, text })
  }
}

function posixDir(path: string): string {
  const dir = dirname(path).split(sep).join('/')
  return dir === '.' ? '' : dir
}

function under(file: string, dir: string): boolean {
  if (!dir) return true
  return file === dir || file.startsWith(dir + '/')
}

function kindOfFile(path: string, text: string): ArtifactKind {
  const name = basename(path)
  if (name === 'SKILL.md') return 'skill'
  if (name === 'package.json') return 'npm'
  if (name === 'pyproject.toml' || name === 'setup.py' || name === 'setup.cfg') return 'pypi'
  if (name === 'mcp.json' || /mcp/i.test(name) && name.endsWith('.json')) return 'mcp'
  if (/"mcpServers"\s*:/.test(text) || /modelcontextprotocol|@mcp\.tool|McpServer|FastMCP/.test(text)) return 'mcp'
  return 'file'
}

function itemId(kind: ArtifactKind, path: string): string {
  return `${kind}:${path || '.'}`
}

/**
 * Discover artifacts under `inputPath`.
 * Report paths are relative to the scan root when it is a directory, or the file name when it is a file.
 */
export function discover(inputPath: string): Discovery {
  const abs = resolve(inputPath)
  let st
  try {
    st = statSync(abs)
  } catch {
    throw new Error(`Path not found: ${inputPath}`)
  }

  const files: DiscoveredFile[] = []
  if (st.isFile()) {
    const text = readText(abs)
    if (text === null) throw new Error(`Cannot read text file: ${inputPath}`)
    files.push({ path: basename(abs), abs, text })
  } else if (st.isDirectory()) {
    walk(abs, abs, files)
  } else {
    throw new Error(`Not a file or directory: ${inputPath}`)
  }

  const items: SupplyItem[] = []
  const claimed = new Set<string>()

  const addItem = (kind: ArtifactKind, itemPath: string, itemFiles: string[]) => {
    const id = itemId(kind, itemPath)
    if (items.some(i => i.id === id)) return
    items.push({ id, kind, path: itemPath || '.', files: itemFiles })
    for (const f of itemFiles) claimed.add(f)
  }

  // Skills: each SKILL.md owns its directory.
  for (const file of files) {
    if (basename(file.path) !== 'SKILL.md') continue
    const dir = posixDir(file.path)
    const owned = files.filter(f => under(f.path, dir)).map(f => f.path)
    addItem('skill', dir || file.path, owned)
  }

  // MCP configs and server source not already claimed by a skill.
  for (const file of files) {
    if (claimed.has(file.path)) continue
    const kind = kindOfFile(file.path, file.text)
    if (kind !== 'mcp') continue
    const dir = posixDir(file.path)
    const owned = files.filter(f => !claimed.has(f.path) && under(f.path, dir || file.path)).map(f => f.path)
    addItem('mcp', dir || file.path, owned.length > 0 ? owned : [file.path])
  }

  // npm / PyPI package folders.
  for (const file of files) {
    const name = basename(file.path)
    const dir = posixDir(file.path)
    if (name === 'package.json') {
      const owned = files.filter(f => under(f.path, dir)).map(f => f.path)
      addItem('npm', dir || file.path, owned)
    }
    if (name === 'pyproject.toml' || name === 'setup.py' || name === 'setup.cfg') {
      const owned = files.filter(f => under(f.path, dir)).map(f => f.path)
      addItem('pypi', dir || file.path, owned)
    }
  }

  const leftover = files.filter(f => !claimed.has(f.path)).map(f => f.path)
  if (items.length === 0) {
    const kind: ArtifactKind = st.isFile() ? kindOfFile(files[0].path, files[0].text) : 'directory'
    addItem(kind === 'file' && !st.isFile() ? 'directory' : kind, st.isFile() ? files[0].path : '.', files.map(f => f.path))
  } else if (leftover.length > 0) {
    addItem(st.isFile() ? 'file' : 'directory', st.isFile() ? leftover[0] : '.', leftover)
  }

  return { root: inputPath, items, files }
}
