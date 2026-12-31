/**
 * ultraprobe — monitor exclude paths
 * `.ultraprobe/monitor.json` and `--exclude` skip fixtures and other known-bad sample dirs.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { isDocumentationArtifact } from '../supply/docs-context.js'

export interface MonitorConfig {
  exclude: string[]
}

/**
 * Monitor output that a later scan must not treat as repository content.
 * The workflow restores the previous baseline to `.ultraprobe/prev/baseline.json`
 * before rescanning, and supply scan would otherwise read those finding excerpts.
 */
export const DEFAULT_MONITOR_EXCLUDES = [
  '.ultraprobe/baseline.json',
  '.ultraprobe/current.json',
  '.ultraprobe/history',
  '.ultraprobe/prev',
] as const

function normalize(path: string): string {
  return path.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '')
}

/** True when `rel` is the excluded path or lives under an excluded directory. */
export function isExcluded(rel: string, patterns: string[]): boolean {
  const path = normalize(rel)
  return patterns.some(raw => {
    const pattern = normalize(raw)
    if (!pattern) return false
    return path === pattern || path.startsWith(`${pattern}/`)
  })
}

/**
 * Monitor skips changelog and research-report paths by default.
 * Supply scan still records those hits at low so a reviewer can see them.
 * SKILL.md is never treated as documentation.
 */
export function isMonitorDocumentationPath(rel: string): boolean {
  return isDocumentationArtifact(rel)
}

export function loadMonitorConfig(root: string): MonitorConfig {
  const path = join(root, '.ultraprobe', 'monitor.json')
  if (!existsSync(path)) return { exclude: [] }
  const raw = JSON.parse(readFileSync(path, 'utf-8')) as unknown
  if (!raw || typeof raw !== 'object') throw new Error(`${path} must be a JSON object`)
  const exclude = (raw as { exclude?: unknown }).exclude
  if (exclude === undefined) return { exclude: [] }
  if (!Array.isArray(exclude) || exclude.some(item => typeof item !== 'string')) {
    throw new Error(`${path} exclude must be an array of paths`)
  }
  return { exclude: exclude.map(normalize).filter(Boolean) }
}

export function collectExcludes(root: string, cli: string[] = []): string[] {
  return [...new Set([
    ...DEFAULT_MONITOR_EXCLUDES,
    ...loadMonitorConfig(root).exclude,
    ...cli.map(normalize).filter(Boolean),
  ])]
}
