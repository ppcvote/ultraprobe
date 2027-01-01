/**
 * ultraprobe init — detect instruction files, MCP configs, manifests, workflows,
 * Dockerfiles, pre-commit configs, and package-manager configs.
 * Never fetches, never reads the user home directory.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, readdirSync, statSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { isCappedLockfilePath } from '../supply/deps-lockfiles.js'
import { listWorkingManifests } from '../supply/deps-git.js'
import { discoverProjectMcpConfigFiles } from '../supply/mcp-config-paths.js'
import { discoverAgentRules } from '../supply/rules-discover.js'
import { discoverDockerfiles } from '../supply/dockerfiles-discover.js'
import { discoverPrecommitFiles } from '../supply/precommit-discover.js'
import { discoverPkgconfigFiles } from '../supply/pkgconfig-discover.js'

export interface InitDetection {
  root: string
  instructionFiles: string[]
  mcpConfigs: string[]
  manifests: string[]
  lockfiles: string[]
  workflows: string[]
  dockerfiles: string[]
  precommitFiles: string[]
  pkgconfigFiles: string[]
  existingWorkflow: boolean
}

function posixRel(root: string, abs: string): string {
  return relative(root, abs).split(sep).join('/')
}

function listWorkflows(root: string): string[] {
  const dir = join(root, '.github', 'workflows')
  if (!existsSync(dir)) return []
  let entries
  try {
    entries = readdirSync(dir, { withFileTypes: true })
  } catch {
    return []
  }
  const found: string[] = []
  for (const entry of entries) {
    if (entry.isSymbolicLink() || !entry.isFile()) continue
    if (!/\.ya?ml$/i.test(entry.name)) continue
    found.push(`.github/workflows/${entry.name}`)
  }
  return found.sort()
}

/** Resolve `inputPath` to an existing directory. */
export function resolveInitRoot(inputPath: string): string {
  const root = resolve(inputPath)
  let st
  try {
    st = statSync(root)
  } catch {
    throw new Error(`Path not found: ${inputPath}`)
  }
  if (!st.isDirectory()) {
    throw new Error(`Not a directory: ${inputPath}`)
  }
  return root
}

/**
 * Detect what the target repository already has.
 * MCP discovery stays repo-local. Home-directory client configs are ignored.
 */
export function detectInitRepo(root: string): InitDetection {
  const abs = resolveInitRoot(root)
  const instructionFiles = discoverAgentRules(abs).files.map(file => file.path.replace(/\\/g, '/')).sort()
  const mcpConfigs = discoverProjectMcpConfigFiles(abs)
    .map(location => posixRel(abs, location.path))
    .sort()
  const manifests = listWorkingManifests(abs)
  const lockfiles = manifests.filter(path => isCappedLockfilePath(path))
  const workflows = listWorkflows(abs)
  const dockerfiles = discoverDockerfiles(abs).files.map(file => file.path.replace(/\\/g, '/')).sort()
  const precommitFiles = discoverPrecommitFiles(abs).files.map(file => file.path.replace(/\\/g, '/')).sort()
  const pkgconfigFiles = discoverPkgconfigFiles(abs).files.map(file => file.path.replace(/\\/g, '/')).sort()
  return {
    root: abs,
    instructionFiles,
    mcpConfigs,
    manifests,
    lockfiles,
    workflows,
    dockerfiles,
    precommitFiles,
    pkgconfigFiles,
    existingWorkflow: existsSync(join(abs, '.github', 'workflows', 'ultraprobe.yml')),
  }
}
