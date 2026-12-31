#!/usr/bin/env node
/**
 * Release guards for the npm publish workflow.
 * Checks that a v* tag matches package.json, and optionally that the
 * checked-out commit is that tag and that the version is not already on npm.
 *
 * Does not publish, tag, or create a GitHub release.
 */

import { readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const TAG_RE = /^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/

export function parseArgs(argv) {
  const opts = {
    tag: '',
    checkGit: false,
    checkRegistry: false,
    registry: 'https://registry.npmjs.org',
    root: process.cwd(),
  }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--tag') opts.tag = argv[++i] ?? ''
    else if (arg === '--check-git') opts.checkGit = true
    else if (arg === '--check-registry') opts.checkRegistry = true
    else if (arg === '--registry') opts.registry = argv[++i] ?? ''
    else if (arg === '--root') opts.root = argv[++i] ?? ''
    else throw new Error(`unknown argument: ${arg}`)
  }
  if (!opts.tag) throw new Error('missing --tag')
  if (!opts.registry) throw new Error('missing --registry value')
  if (!opts.root) throw new Error('missing --root value')
  return opts
}

export function readPackageVersion(root) {
  const pkg = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8'))
  const lock = JSON.parse(readFileSync(resolve(root, 'package-lock.json'), 'utf8'))
  if (typeof pkg.name !== 'string' || !pkg.name) throw new Error('package.json is missing name')
  if (typeof pkg.version !== 'string' || !pkg.version) throw new Error('package.json is missing version')
  if (lock.version !== pkg.version) {
    throw new Error(`package-lock.json version ${lock.version} does not match package.json ${pkg.version}`)
  }
  const lockRoot = lock.packages?.['']?.version
  if (lockRoot !== pkg.version) {
    throw new Error(`package-lock.json packages[""].version ${lockRoot} does not match package.json ${pkg.version}`)
  }
  assertServerJsonMatchesPackage(root, pkg)
  return { name: pkg.name, version: pkg.version, mcpName: pkg.mcpName }
}

export function readServerJson(root) {
  return JSON.parse(readFileSync(resolve(root, 'server.json'), 'utf8'))
}

export function assertServerJsonMatchesPackage(root, pkg) {
  const server = readServerJson(root)
  if (typeof pkg.mcpName !== 'string' || !pkg.mcpName) {
    throw new Error('package.json is missing mcpName required by the MCP Registry')
  }
  if (typeof server.name !== 'string' || !server.name) throw new Error('server.json is missing name')
  if (typeof server.version !== 'string' || !server.version) throw new Error('server.json is missing version')
  if (server.version !== pkg.version) {
    throw new Error(`server.json version ${server.version} does not match package.json ${pkg.version}`)
  }
  if (server.name !== pkg.mcpName) {
    throw new Error(`server.json name ${server.name} does not match package.json mcpName ${pkg.mcpName}`)
  }
  const packages = Array.isArray(server.packages) ? server.packages : []
  if (packages.length === 0) throw new Error('server.json is missing a packages entry')
  for (const [index, entry] of packages.entries()) {
    if (entry?.version !== pkg.version) {
      throw new Error(`server.json packages[${index}].version ${entry?.version} does not match package.json ${pkg.version}`)
    }
  }
  return server
}

export function assertTagMatchesVersion(tag, version) {
  if (!TAG_RE.test(tag)) {
    throw new Error(`tag must look like vX.Y.Z, got: ${tag}`)
  }
  const expected = `v${version}`
  if (tag !== expected) {
    throw new Error(`tag ${tag} does not match package.json version ${version} (expected ${expected})`)
  }
}

export function assertHeadIsTag(tag, root) {
  const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim()
  let tagged
  try {
    tagged = execFileSync('git', ['rev-parse', `${tag}^{commit}`], { cwd: root, encoding: 'utf8' }).trim()
  } catch {
    throw new Error(`git tag ${tag} was not found in this checkout`)
  }
  if (head !== tagged) {
    throw new Error(`HEAD ${head} is not the commit tagged ${tag} (${tagged})`)
  }
}

export async function assertVersionNotPublished(name, version, registry) {
  const url = `${registry.replace(/\/$/, '')}/${encodeURIComponent(name)}/${encodeURIComponent(version)}`
  let response
  try {
    response = await fetch(url, { headers: { accept: 'application/json' } })
  } catch (err) {
    throw new Error(`could not query ${url}: ${err instanceof Error ? err.message : err}`)
  }
  if (response.status === 404) return
  if (!response.ok) {
    throw new Error(`registry returned HTTP ${response.status} for ${name}@${version}`)
  }
  throw new Error(`${name}@${version} is already published on ${registry}`)
}

export async function run(argv) {
  const opts = parseArgs(argv)
  const { name, version } = readPackageVersion(opts.root)
  assertTagMatchesVersion(opts.tag, version)
  if (opts.checkGit) assertHeadIsTag(opts.tag, opts.root)
  if (opts.checkRegistry) await assertVersionNotPublished(name, version, opts.registry)
  return { name, version, tag: opts.tag }
}

const invokedDirectly = process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url
if (invokedDirectly) {
  run(process.argv.slice(2)).then(
    ({ name, version, tag }) => {
      console.log(`${name}@${version} matches tag ${tag}`)
    },
    err => {
      console.error(err instanceof Error ? err.message : err)
      process.exit(1)
    },
  )
}
