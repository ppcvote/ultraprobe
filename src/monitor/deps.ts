/**
 * ultraprobe — read dependency names from package manifests and lockfiles
 * Used only for heuristic KEV matching. Does not install or resolve packages.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { readFileSync } from 'node:fs'
import { basename } from 'node:path'
import type { DependencyRef } from './types.js'

function add(out: DependencyRef[], seen: Set<string>, dep: DependencyRef): void {
  const key = `${dep.ecosystem}:${dep.name.toLowerCase()}:${dep.file}`
  if (seen.has(key) || !dep.name) return
  seen.add(key)
  out.push(dep)
}

function parsePackageJson(file: string, text: string, out: DependencyRef[], seen: Set<string>): void {
  let json: Record<string, unknown>
  try {
    json = JSON.parse(text) as Record<string, unknown>
  } catch {
    return
  }
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    const block = json[field]
    if (!block || typeof block !== 'object') continue
    for (const [name, version] of Object.entries(block as Record<string, unknown>)) {
      add(out, seen, { name, version: typeof version === 'string' ? version : undefined, ecosystem: 'npm', file })
    }
  }
}

function parsePackageLock(file: string, text: string, out: DependencyRef[], seen: Set<string>): void {
  let json: Record<string, unknown>
  try {
    json = JSON.parse(text) as Record<string, unknown>
  } catch {
    return
  }
  const packages = json.packages
  if (packages && typeof packages === 'object') {
    for (const [pkgPath, meta] of Object.entries(packages as Record<string, unknown>)) {
      if (!pkgPath) continue
      const name = pkgPath.replace(/^node_modules\//, '').replace(/\/node_modules\//g, '/')
      const version = meta && typeof meta === 'object' && 'version' in meta ? String((meta as { version: unknown }).version) : undefined
      add(out, seen, { name: name.split('/').pop() ?? name, version, ecosystem: 'npm', file })
    }
  }
  const deps = json.dependencies
  if (deps && typeof deps === 'object') {
    for (const [name, meta] of Object.entries(deps as Record<string, unknown>)) {
      const version = meta && typeof meta === 'object' && 'version' in meta ? String((meta as { version: unknown }).version) : undefined
      add(out, seen, { name, version, ecosystem: 'npm', file })
    }
  }
}

function parseRequirements(file: string, text: string, out: DependencyRef[], seen: Set<string>): void {
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim()
    if (!line || line.startsWith('-')) continue
    const match = /^([A-Za-z0-9_.-]+)\s*(?:[=<>!~]=?|===)?\s*([^;]+)?/.exec(line)
    if (!match) continue
    add(out, seen, { name: match[1], version: match[2]?.trim(), ecosystem: 'pypi', file })
  }
}

function parsePyproject(file: string, text: string, out: DependencyRef[], seen: Set<string>): void {
  const block = /\[project\][\s\S]*?dependencies\s*=\s*\[([\s\S]*?)\]/.exec(text)
  if (block) parseRequirements(file, block[1].replace(/["',]/g, '\n'), out, seen)
  const poetry = /\[tool\.poetry\.dependencies\]([\s\S]*?)(?:\n\[|$)/.exec(text)
  if (poetry) {
    for (const line of poetry[1].split(/\r?\n/)) {
      const match = /^([A-Za-z0-9_.-]+)\s*=/.exec(line.trim())
      if (match && match[1] !== 'python') add(out, seen, { name: match[1], ecosystem: 'pypi', file })
    }
  }
}

function parseYarnLock(file: string, text: string, out: DependencyRef[], seen: Set<string>): void {
  for (const line of text.split(/\r?\n/)) {
    const match = /^"?(@?[^@"\s]+)@/.exec(line)
    if (match) add(out, seen, { name: match[1], ecosystem: 'npm', file })
  }
}

function parsePnpmLock(file: string, text: string, out: DependencyRef[], seen: Set<string>): void {
  for (const line of text.split(/\r?\n/)) {
    const match = /^\s{2}\/?(@?[^@\s/]+(?:\/[^@\s]+)?)@/.exec(line)
    if (match) add(out, seen, { name: match[1], ecosystem: 'npm', file })
  }
}

/** Collect dependency names from one manifest or lockfile. */
export function parseDependencyFile(file: string, text = readFileSync(file, 'utf-8')): DependencyRef[] {
  const out: DependencyRef[] = []
  const seen = new Set<string>()
  const name = basename(file).toLowerCase()
  if (name === 'package.json') parsePackageJson(file, text, out, seen)
  else if (name === 'package-lock.json' || name === 'npm-shrinkwrap.json') parsePackageLock(file, text, out, seen)
  else if (name === 'yarn.lock') parseYarnLock(file, text, out, seen)
  else if (name === 'pnpm-lock.yaml') parsePnpmLock(file, text, out, seen)
  else if (name.startsWith('requirements') && name.endsWith('.txt')) parseRequirements(file, text, out, seen)
  else if (name === 'pyproject.toml' || name === 'pipfile') parsePyproject(file, text, out, seen)
  else if (name === 'pipfile.lock' || name === 'poetry.lock') {
    try {
      const json = JSON.parse(text) as Record<string, unknown>
      for (const section of ['default', 'develop', 'packages']) {
        const block = json[section]
        if (block && typeof block === 'object') {
          for (const pkg of Object.keys(block as object)) add(out, seen, { name: pkg, ecosystem: 'pypi', file })
        }
      }
    } catch {
      parseRequirements(file, text, out, seen)
    }
  }
  return out
}
