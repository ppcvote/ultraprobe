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

const PACKAGE_CANDIDATES = [
  fileURLToPath(new URL('../../package.json', import.meta.url)),
  fileURLToPath(new URL('../../../package.json', import.meta.url)),
]

export const MONITOR_INIT_NOTE =
  'This workflow needs ultraprobe >= 2.4.0 published to npm. Until that release is on npm, run the CLI from a checkout that includes monitor.'

/** Version from this install's package.json, used to pin the generated workflow. */
export function readPackageVersion(): string {
  for (const path of PACKAGE_CANDIDATES) {
    if (!existsSync(path)) continue
    const version = (JSON.parse(readFileSync(path, 'utf-8')) as { version?: string }).version
    if (typeof version === 'string' && /^\d+\.\d+\.\d+$/.test(version)) return version
  }
  throw new Error('Could not read the ultraprobe version from package.json.')
}

export function readWorkflowTemplate(): string {
  for (const path of TEMPLATE_CANDIDATES) {
    if (existsSync(path)) return readFileSync(path, 'utf-8')
  }
  throw new Error('Monitor workflow template is missing from this install.')
}

/** Pin the template to the package.json version of this install. */
export function renderWorkflowTemplate(version = readPackageVersion()): string {
  const rendered = readWorkflowTemplate().replaceAll('__ULTRAPROBE_VERSION__', version)
  if (rendered.includes('__ULTRAPROBE_VERSION__')) {
    throw new Error('Monitor workflow template still has an unreplaced version placeholder.')
  }
  return rendered
}

/** Write `.github/workflows/ultraprobe-monitor.yml` under `root`. */
export function initMonitorWorkflow(root: string, force = false): string {
  const dest = join(root, '.github', 'workflows', 'ultraprobe-monitor.yml')
  if (existsSync(dest) && !force) {
    throw new Error(`${dest} already exists. Pass --force to overwrite.`)
  }
  mkdirSync(dirname(dest), { recursive: true })
  writeFileSync(dest, renderWorkflowTemplate())
  return dest
}
