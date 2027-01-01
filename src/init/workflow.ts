/**
 * ultraprobe init — render `.github/workflows/ultraprobe.yml`.
 * Pins the composite Action to the current major version tag.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { VERSION } from '../version.js'
import type { InitDetection } from './detect.js'

export const ACTION_REPO = 'ppcvote/ultraprobe'
export const WORKFLOW_REL_PATH = '.github/workflows/ultraprobe.yml'
export const WORKFLOW_BACKUP_SUFFIX = '.ultraprobe-bak'

export interface WorkflowInputs {
  'scan-deps': boolean
  'scan-rules': boolean
  'scan-mcp-config': boolean
  'scan-workflows': boolean
  'scan-dockerfiles': boolean
  'scan-precommit': boolean
  'scan-pkgconfig': boolean
  'pr-comment': boolean
  'summary-lang': 'en' | 'zh-TW'
}

/** Current major tag, for example `v2` from `2.6.0`. */
export function actionMajorTag(version = VERSION): string {
  const major = version.split('.')[0]
  if (!/^\d+$/.test(major)) {
    throw new Error(`Could not read a major version from ${version}.`)
  }
  return `v${major}`
}

export function actionRef(version = VERSION): string {
  return `${ACTION_REPO}@${actionMajorTag(version)}`
}

/**
 * Choose Action inputs from detection.
 * scan-deps follows lockfiles, scan-rules follows instruction files,
 * scan-mcp-config follows repo-local MCP configs, scan-workflows follows
 * .github/workflows files, scan-dockerfiles follows Dockerfile and Containerfile
 * paths, scan-precommit follows pre-commit config files, and scan-pkgconfig
 * follows package-manager config files. pr-comment stays false.
 * When none of those scans would run, scan-rules is enabled so the Action still has a valid input.
 */
export function workflowInputs(detection: InitDetection, lang: 'en' | 'zh-TW'): WorkflowInputs {
  const scanDeps = detection.lockfiles.length > 0
  const scanMcp = detection.mcpConfigs.length > 0
  const scanWorkflows = detection.workflows.length > 0
  const scanDockerfiles = detection.dockerfiles.length > 0
  const scanPrecommit = detection.precommitFiles.length > 0
  const scanPkgconfig = detection.pkgconfigFiles.length > 0
  let scanRules = detection.instructionFiles.length > 0
  if (!scanDeps && !scanRules && !scanMcp && !scanWorkflows && !scanDockerfiles && !scanPrecommit && !scanPkgconfig) scanRules = true
  return {
    'scan-deps': scanDeps,
    'scan-rules': scanRules,
    'scan-mcp-config': scanMcp,
    'scan-workflows': scanWorkflows,
    'scan-dockerfiles': scanDockerfiles,
    'scan-precommit': scanPrecommit,
    'scan-pkgconfig': scanPkgconfig,
    'pr-comment': false,
    'summary-lang': lang,
  }
}

function yamlBool(value: boolean): string {
  return value ? "'true'" : "'false'"
}

/** Render the workflow file that init would write. */
export function renderInitWorkflow(detection: InitDetection, lang: 'en' | 'zh-TW', version = VERSION): string {
  const inputs = workflowInputs(detection, lang)
  const lines = [
    '# Written by `ultraprobe init`. Review before committing.',
    'name: UltraProbe',
    '',
    'on:',
    '  push:',
    '  pull_request:',
    '',
    'permissions:',
    '  contents: read',
    '  actions: read',
    '  security-events: write',
    '',
    'jobs:',
    '  scan:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v7',
    '',
    '      - name: UltraProbe',
    `        uses: ${actionRef(version)}`,
    '        with:',
    `          scan-deps: ${yamlBool(inputs['scan-deps'])}`,
    `          scan-rules: ${yamlBool(inputs['scan-rules'])}`,
    `          scan-mcp-config: ${yamlBool(inputs['scan-mcp-config'])}`,
    `          scan-workflows: ${yamlBool(inputs['scan-workflows'])}`,
    `          scan-dockerfiles: ${yamlBool(inputs['scan-dockerfiles'])}`,
    `          scan-precommit: ${yamlBool(inputs['scan-precommit'])}`,
    `          scan-pkgconfig: ${yamlBool(inputs['scan-pkgconfig'])}`,
    `          pr-comment: ${yamlBool(inputs['pr-comment'])}`,
    `          summary-lang: ${inputs['summary-lang']}`,
    '',
  ]
  return lines.join('\n')
}

/** Input names under a workflow `with:` block. */
export function workflowWithInputs(yaml: string): string[] {
  const names: string[] = []
  let inWith = false
  for (const raw of yaml.split(/\r?\n/)) {
    if (/^\s+with:\s*$/.test(raw)) {
      inWith = true
      continue
    }
    if (!inWith) continue
    const match = raw.match(/^\s{10}([A-Za-z0-9-]+):/)
    if (match) {
      names.push(match[1])
      continue
    }
    if (raw.trim() !== '' && !/^\s{10}/.test(raw)) inWith = false
  }
  return names
}

/** Input names declared in action.yml. */
export function actionYmlInputs(actionYml: string): string[] {
  const names: string[] = []
  let inInputs = false
  for (const raw of actionYml.split(/\r?\n/)) {
    if (raw === 'inputs:') {
      inInputs = true
      continue
    }
    if (!inInputs) continue
    if (/^[A-Za-z]/.test(raw)) break
    const match = raw.match(/^  ([A-Za-z0-9-]+):\s*$/)
    if (match) names.push(match[1])
  }
  return names
}
