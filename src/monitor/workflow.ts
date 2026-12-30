/**
 * ultraprobe — workflow template loader
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const TEMPLATE_CANDIDATES = [
  fileURLToPath(new URL('../../templates/ultraprobe-monitor.yml', import.meta.url)),
  fileURLToPath(new URL('../../../templates/ultraprobe-monitor.yml', import.meta.url)),
]

export function readWorkflowTemplate(): string {
  for (const path of TEMPLATE_CANDIDATES) {
    if (existsSync(path)) return readFileSync(path, 'utf-8')
  }
  throw new Error('Monitor workflow template is missing from this install.')
}

/** Write `.github/workflows/ultraprobe-monitor.yml` under `root`. */
export function initMonitorWorkflow(root: string, force = false): string {
  const dest = join(root, '.github', 'workflows', 'ultraprobe-monitor.yml')
  if (existsSync(dest) && !force) {
    throw new Error(`${dest} already exists. Pass --force to overwrite.`)
  }
  mkdirSync(dirname(dest), { recursive: true })
  writeFileSync(dest, readWorkflowTemplate())
  return dest
}
