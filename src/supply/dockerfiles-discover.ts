/**
 * ultraprobe — find Dockerfile and Containerfile paths.
 * Reads files only. Never builds images or talks to a registry.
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

export interface DockerfilesDiscovery {
  root: string
  files: DiscoveredFile[]
}

function posix(path: string): string {
  return path.replace(/\\/g, '/')
}

/** True for Dockerfile, Dockerfile.*, *.Dockerfile, and Containerfile. */
export function isDockerfilePath(relPath: string): boolean {
  const name = basename(posix(relPath)).toLowerCase()
  if (name === 'dockerfile' || name === 'containerfile') return true
  if (name.startsWith('dockerfile.')) return true
  if (name.endsWith('.dockerfile')) return true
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
    if (!isDockerfilePath(rel) && !isDockerfilePath(abs)) continue
    const file = readDiscovered(abs, rel)
    if (file) files.push(file)
  }
}

/**
 * Discover Dockerfile and Containerfile paths under `inputPath`.
 * Report paths are relative to the scan root when it is a directory, or the file name when it is a file.
 */
export function discoverDockerfiles(inputPath: string): DockerfilesDiscovery {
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
    if (!isDockerfilePath(inputPath) && !isDockerfilePath(file.path) && !isDockerfilePath(abs)) {
      throw new Error(`Not a Dockerfile or Containerfile: ${inputPath}`)
    }
    files.push(file)
  } else if (st.isDirectory()) {
    walk(abs, abs, files)
  } else {
    throw new Error(`Not a file or directory: ${inputPath}`)
  }

  files.sort((a, b) => a.path.localeCompare(b.path))
  return { root: inputPath, files }
}
