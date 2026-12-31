/**
 * ultraprobe — read dependency manifests from the working tree and a git ref.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { spawnSync } from 'node:child_process'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { isManifestPath, isSkippedDir } from './deps-manifest.js'
import { isCappedLockfilePath, LOCKFILE_OVERSIZED_MARK, MAX_LOCKFILE_BYTES } from './deps-lockfiles.js'

export interface GitRun {
  code: number | null
  stdout: string
  stderr: string
}

export function runGit(cwd: string, args: string[]): GitRun {
  const result = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 16 * 1024 * 1024,
  })
  return {
    code: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
  }
}

export function assertGitRepo(cwd: string, command = '--deps'): void {
  const result = runGit(cwd, ['rev-parse', '--is-inside-work-tree'])
  if (result.code !== 0 || result.stdout.trim() !== 'true') {
    throw new Error(`ultraprobe supply ${command} needs a git repository.`)
  }
}

/** Reject values git could parse as options. Callers still pass refs after --end-of-options. */
export function assertSafeGitRef(base: string): void {
  if (base.trim() === '' || base.startsWith('-')) {
    throw new Error(`Invalid --base ${JSON.stringify(base)}: expected a git ref that does not start with '-'.`)
  }
}

export function resolveCompareRefs(cwd: string, base?: string, command = '--deps'): { baseRef: string; compareLabel: string } {
  assertGitRepo(cwd, command)
  if (!base) {
    const head = runGit(cwd, ['rev-parse', '--verify', '--end-of-options', 'HEAD'])
    if (head.code !== 0) throw new Error(`ultraprobe supply ${command} needs a HEAD commit to compare against.`)
    return { baseRef: 'HEAD', compareLabel: 'working tree' }
  }
  assertSafeGitRef(base)
  const merge = runGit(cwd, ['merge-base', '--end-of-options', 'HEAD', base])
  if (merge.code === 0 && merge.stdout.trim() !== '') {
    return { baseRef: merge.stdout.trim(), compareLabel: 'working tree' }
  }
  const verify = runGit(cwd, ['rev-parse', '--verify', '--end-of-options', base])
  if (verify.code !== 0) {
    throw new Error(`Cannot resolve --base ${base}: ${merge.stderr.trim() || verify.stderr.trim() || 'unknown git ref'}`)
  }
  return { baseRef: verify.stdout.trim(), compareLabel: 'working tree' }
}

function toPosix(rel: string): string {
  return rel.split('\\').join('/')
}

export function listWorkingManifests(root: string): string[] {
  const found: string[] = []
  const walk = (dir: string): void => {
    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch {
      return
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const abs = join(dir, entry.name)
      if (entry.isDirectory()) {
        if (isSkippedDir(entry.name)) continue
        walk(abs)
        continue
      }
      if (!entry.isFile()) continue
      const rel = toPosix(relative(root, abs))
      if (isManifestPath(rel)) found.push(rel)
    }
  }
  walk(root)
  return found.sort()
}

export function listRefManifests(cwd: string, ref: string): string[] {
  const result = runGit(cwd, ['ls-tree', '-r', '--name-only', '-z', '--end-of-options', ref])
  if (result.code !== 0) {
    throw new Error(`Cannot list files at ${ref}: ${result.stderr.trim() || 'git ls-tree failed'}`)
  }
  return result.stdout.split('\0').filter(path => path !== '' && isManifestPath(path)).sort()
}

export function readWorkingManifests(root: string): Map<string, string> {
  const files = new Map<string, string>()
  for (const rel of listWorkingManifests(root)) {
    const abs = resolve(root, rel)
    try {
      const st = statSync(abs)
      if (!st.isFile()) continue
      if (isCappedLockfilePath(rel) && st.size > MAX_LOCKFILE_BYTES) {
        files.set(rel, LOCKFILE_OVERSIZED_MARK)
        continue
      }
      files.set(rel, readFileSync(abs, 'utf8'))
    } catch {
      // Unreadable manifests are skipped; the scan reports remaining packages.
    }
  }
  return files
}

export function readRefManifests(cwd: string, ref: string): Map<string, string> {
  const files = new Map<string, string>()
  for (const rel of listRefManifests(cwd, ref)) {
    const shown = runGit(cwd, ['show', `${ref}:${rel}`])
    if (shown.code !== 0) continue
    if (isCappedLockfilePath(rel) && shown.stdout.length > MAX_LOCKFILE_BYTES) {
      files.set(rel, LOCKFILE_OVERSIZED_MARK)
      continue
    }
    files.set(rel, shown.stdout)
  }
  return files
}
