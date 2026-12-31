/**
 * ultraprobe — find GitHub Actions workflow files and composite action.yml files.
 * Reads files only. Never fetches actions or resolves tags.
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

export interface WorkflowsDiscovery {
  root: string
  files: DiscoveredFile[]
}

function posix(path: string): string {
  return path.replace(/\\/g, '/')
}

/** True for `.github/workflows/*.yml|yaml` (any depth of repo prefix). */
export function isWorkflowFile(relPath: string): boolean {
  const path = posix(relPath).replace(/^\.\//, '')
  return /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(path)
}

export function isActionManifest(relPath: string): boolean {
  const name = basename(posix(relPath)).toLowerCase()
  return name === 'action.yml' || name === 'action.yaml'
}

/** Composite actions declare `runs.using: composite`. JavaScript and Docker actions are skipped. */
export function isCompositeActionText(text: string): boolean {
  return /(?:^|\n)\s*using:\s*['"]?composite['"]?\s*(?:#.*)?$/im.test(text)
}

export function isScannedWorkflowPath(relPath: string, text?: string): boolean {
  if (isWorkflowFile(relPath)) return true
  if (!isActionManifest(relPath)) return false
  return text === undefined ? true : isCompositeActionText(text)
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

function maybeKeep(file: DiscoveredFile): boolean {
  if (isWorkflowFile(file.path)) return true
  if (!isActionManifest(file.path)) return false
  if (file.unscanned) return true
  return isCompositeActionText(file.text)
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
    const absPosix = abs.split(sep).join('/')
    if (!isWorkflowFile(rel) && !isWorkflowFile(absPosix) && !isActionManifest(rel)) continue
    const file = readDiscovered(abs, rel)
    if (file && maybeKeep({ ...file, path: isWorkflowFile(absPosix) ? absPosix : file.path })) files.push(file)
  }
}

/**
 * Discover workflow and composite action files under `inputPath`.
 * Report paths are relative to the scan root when it is a directory, or the file name when it is a file.
 */
export function discoverWorkflowFiles(inputPath: string): WorkflowsDiscovery {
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
    const named = posix(inputPath)
    const yaml = /\.ya?ml$/i.test(basename(named))
    if (isActionManifest(named) || isActionManifest(file.path)) {
      if (!file.unscanned && !isCompositeActionText(file.text)) {
        throw new Error(`Not a composite action file: ${inputPath}`)
      }
    } else if (!yaml && !isWorkflowFile(named)) {
      throw new Error(`Not a GitHub Actions workflow or composite action file: ${inputPath}`)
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
