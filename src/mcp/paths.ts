/**
 * ultraprobe mcp — resolve scan paths and keep them inside an allowed root.
 * Read-only: this module never writes, executes, or follows a path out of root.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, lstatSync, readdirSync, realpathSync, statSync } from 'node:fs'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'
import { HARD_FILE_BYTES } from '../supply/discover.js'

/** Same skip list as supply discovery, so a count matches what a scan would read. */
const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'dist', 'coverage', '__pycache__', '.venv', 'venv', '.tox', '.mypy_cache',
])

/** Cap on files a single MCP supply scan may walk. Supply itself has no count cap. */
export const MAX_SCAN_FILES = 2_000

export class McpPathError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'McpPathError'
  }
}

export function resolveAllowedRoot(root: string): string {
  const abs = resolve(root)
  if (!existsSync(abs)) throw new McpPathError(`Allowed root not found: ${root}`)
  let real: string
  try {
    real = realpathSync(abs)
  } catch {
    throw new McpPathError(`Cannot resolve allowed root: ${root}`)
  }
  let st
  try {
    st = statSync(real)
  } catch {
    throw new McpPathError(`Cannot stat allowed root: ${root}`)
  }
  if (!st.isDirectory()) throw new McpPathError(`Allowed root is not a directory: ${root}`)
  return real
}

export function pathIsInsideRoot(rootReal: string, targetReal: string): boolean {
  const rel = relative(rootReal, targetReal)
  // On Windows, a path on another drive is returned as an absolute path, not `..\`.
  return rel === '' || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${sep}`))
}

function insideRoot(rootReal: string, targetReal: string): boolean {
  return pathIsInsideRoot(rootReal, targetReal)
}

/**
 * Resolve `inputPath` against `cwd`, follow symlinks, and refuse anything
 * whose real path sits outside `rootReal`.
 */
export function resolveInsideRoot(inputPath: string, rootReal: string, cwd: string): string {
  if (typeof inputPath !== 'string' || inputPath.trim() === '') {
    throw new McpPathError('Path is required.')
  }
  if (inputPath.includes('\0')) throw new McpPathError('Path contains a NUL byte.')

  // Relative paths follow cwd when the process started inside the allowed root.
  // `--root` from another working directory still resolves `.` against that root.
  let base = cwd
  if (!isAbsolute(inputPath)) {
    try {
      if (!insideRoot(rootReal, realpathSync(cwd))) base = rootReal
    } catch {
      base = rootReal
    }
  }
  const unresolved = isAbsolute(inputPath) ? resolve(inputPath) : resolve(base, inputPath)
  if (!existsSync(unresolved)) throw new McpPathError(`Path not found: ${inputPath}`)

  let real: string
  try {
    real = realpathSync(unresolved)
  } catch {
    throw new McpPathError(`Cannot resolve path: ${inputPath}`)
  }
  if (!insideRoot(rootReal, real)) {
    throw new McpPathError(`Path is outside the allowed root: ${inputPath}`)
  }
  return real
}

function countFiles(absDir: string, acc: { n: number }): void {
  if (acc.n > MAX_SCAN_FILES) return
  let entries
  try {
    entries = readdirSync(absDir, { withFileTypes: true })
  } catch {
    return
  }
  for (const entry of entries) {
    if (acc.n > MAX_SCAN_FILES) return
    const abs = join(absDir, entry.name)
    let st
    try {
      st = lstatSync(abs)
    } catch {
      continue
    }
    if (st.isSymbolicLink()) continue
    if (st.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue
      countFiles(abs, acc)
      continue
    }
    if (st.isFile()) acc.n++
  }
}

/** Refuse a supply target that is too large for one MCP call. */
export function assertScanLimits(realPath: string): void {
  let st
  try {
    st = statSync(realPath)
  } catch {
    throw new McpPathError(`Cannot stat path: ${realPath}`)
  }
  if (st.isFile()) {
    if (st.size > HARD_FILE_BYTES) {
      throw new McpPathError(`File exceeds the ${HARD_FILE_BYTES} byte supply scan limit.`)
    }
    return
  }
  if (!st.isDirectory()) throw new McpPathError(`Not a file or directory: ${realPath}`)
  const acc = { n: 0 }
  countFiles(realPath, acc)
  if (acc.n > MAX_SCAN_FILES) {
    throw new McpPathError(`Scan target has more than ${MAX_SCAN_FILES} files.`)
  }
}

export function assertReadableJsonFile(realPath: string): void {
  let st
  try {
    st = statSync(realPath)
  } catch {
    throw new McpPathError(`Cannot stat path: ${realPath}`)
  }
  if (!st.isFile()) throw new McpPathError(`Not a file: ${realPath}`)
  if (st.size > HARD_FILE_BYTES) {
    throw new McpPathError(`File exceeds the ${HARD_FILE_BYTES} byte limit.`)
  }
}
