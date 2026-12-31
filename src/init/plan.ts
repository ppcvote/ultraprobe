/**
 * ultraprobe init — plan and apply the workflow write.
 * Dry-run by default. Never overwrites unless force is set. Backs up first.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { copyFileSync, existsSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { applyInstall, planInstall, type InstallResult } from '../hooks/install.js'
import { formatPrint, type HookAgent } from '../hooks/snippet.js'
import { detectInitRepo, resolveInitRoot, type InitDetection } from './detect.js'
import {
  actionRef,
  renderInitWorkflow,
  WORKFLOW_BACKUP_SUFFIX,
  WORKFLOW_REL_PATH,
  workflowInputs,
  type WorkflowInputs,
} from './workflow.js'

export type InitFileAction = 'write' | 'overwrite' | 'skip-exists'

export interface InitFilePlan {
  path: string
  absPath: string
  action: InitFileAction
  backupPath: string | null
  content: string
}

export interface InitHooksPlan {
  agent: HookAgent
  mode: 'install' | 'print'
  install: InstallResult | null
  snippet: string | null
}

export interface InitPlan {
  dryRun: boolean
  write: boolean
  force: boolean
  lang: 'en' | 'zh-TW'
  root: string
  detected: InitDetection
  inputs: WorkflowInputs
  actionRef: string
  files: InitFilePlan[]
  hooks: InitHooksPlan | null
  wrote: string[]
}

export interface InitOptions {
  path?: string
  write?: boolean
  force?: boolean
  hooks?: HookAgent
  lang?: 'en' | 'zh-TW'
}

function realOrResolved(path: string): string {
  try {
    return realpathSync(path)
  } catch {
    return resolve(path)
  }
}

function existingAncestor(path: string): string {
  let current = resolve(path)
  while (!existsSync(current)) {
    const parent = dirname(current)
    if (parent === current) break
    current = parent
  }
  return current
}

function insideRoot(root: string, target: string): boolean {
  const rel = relative(realOrResolved(root), realOrResolved(target))
  if (rel === '') return true
  if (isAbsolute(rel)) return false
  const norm = rel.replace(/\\/g, '/')
  return norm !== '..' && !norm.startsWith('../')
}

function assertInsideRoot(root: string, target: string): void {
  const ancestor = existingAncestor(target)
  if (!insideRoot(root, ancestor) || !insideRoot(root, resolve(target))) {
    throw new Error(`Refusing to write outside ${root}: ${target}`)
  }
}

function workflowPlan(root: string, content: string, force: boolean): InitFilePlan {
  const absPath = join(root, '.github', 'workflows', 'ultraprobe.yml')
  assertInsideRoot(root, absPath)
  const exists = existsSync(absPath)
  if (exists && !force) {
    return {
      path: WORKFLOW_REL_PATH,
      absPath,
      action: 'skip-exists',
      backupPath: null,
      content,
    }
  }
  return {
    path: WORKFLOW_REL_PATH,
    absPath,
    action: exists ? 'overwrite' : 'write',
    backupPath: exists ? `${absPath}${WORKFLOW_BACKUP_SUFFIX}` : null,
    content,
  }
}

function hooksPlan(root: string, agent: HookAgent, write: boolean): InitHooksPlan {
  if (agent === 'claude-code') {
    const preview = planInstall({ cwd: root, project: true })
    assertInsideRoot(root, preview.path)
    const install = write
      ? applyInstall({ cwd: root, project: true, yes: true })
      : preview
    assertInsideRoot(root, install.path)
    return { agent, mode: 'install', install, snippet: null }
  }
  return { agent, mode: 'print', install: null, snippet: formatPrint(agent) }
}

/** Build the init plan. Does not write unless `write` is true. */
export function planInit(options: InitOptions = {}): InitPlan {
  const root = resolveInitRoot(options.path ?? process.cwd())
  const lang = options.lang ?? 'en'
  const detected = detectInitRepo(root)
  const inputs = workflowInputs(detected, lang)
  const content = renderInitWorkflow(detected, lang)
  const files = [workflowPlan(root, content, options.force === true)]
  const write = options.write === true
  return {
    dryRun: !write,
    write,
    force: options.force === true,
    lang,
    root,
    detected,
    inputs,
    actionRef: actionRef(),
    files,
    hooks: options.hooks ? hooksPlan(root, options.hooks, false) : null,
    wrote: [],
  }
}

function writeWorkflow(file: InitFilePlan): void {
  mkdirSync(dirname(file.absPath), { recursive: true })
  if (file.action === 'overwrite' && file.backupPath && existsSync(file.absPath)) {
    copyFileSync(file.absPath, file.backupPath)
  }
  writeFileSync(file.absPath, file.content, 'utf8')
}

/**
 * Apply an init plan. Dry-run writes nothing.
 * `--write` without `--force` refuses to overwrite an existing workflow.
 */
export function applyInit(options: InitOptions = {}): InitPlan {
  const plan = planInit(options)
  if (options.write !== true) return plan

  const blocked = plan.files.find(file => file.action === 'skip-exists')
  if (blocked) {
    throw new Error(`${blocked.absPath} already exists. Pass --force to overwrite.`)
  }

  const wrote: string[] = []
  for (const file of plan.files) {
    assertInsideRoot(plan.root, file.absPath)
    writeWorkflow(file)
    wrote.push(file.path)
    if (file.backupPath) wrote.push(relative(plan.root, file.backupPath).replace(/\\/g, '/'))
  }

  let hooks = plan.hooks
  if (options.hooks) {
    hooks = hooksPlan(plan.root, options.hooks, true)
    if (hooks.install?.wrote) {
      wrote.push(relative(plan.root, hooks.install.path).replace(/\\/g, '/'))
    }
  }

  return { ...plan, dryRun: false, hooks, wrote }
}
