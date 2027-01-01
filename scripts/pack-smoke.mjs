#!/usr/bin/env node
/**
 * Install an npm pack tarball into a temp directory and smoke-test the
 * installed CLI. The install and every CLI call stay offline.
 *
 * Usage: node scripts/pack-smoke.mjs [ultraprobe-x.y.z.tgz]
 */

import { spawn, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const EXPECTED_VERSION = '2.6.0'
const REQUIRED_DOCS = [
  'docs/RELEASE.md',
  'docs/agent-hooks.md',
  'docs/mcp-config-audit.md',
  'docs/mcp-server.md',
  'docs/monthly-owner.md',
  'docs/outage.md',
  'docs/outage.zh-TW.md',
  'docs/rules-scan.md',
  'docs/scoring.md',
  'docs/github-action.md',
  'docs/init.md',
  'docs/supply-deps.md',
  'docs/supply-output.md',
  'docs/verified-badge.md',
  'docs/workflows-scan.md',
  'docs/precommit-scan.md',
  'docs/dockerfile-scan.md',
  'docs/pkgconfig-scan.md',
]

function fail(message) {
  console.error(message)
  process.exit(1)
}

function npmCmd() {
  return process.platform === 'win32' ? 'npm.cmd' : 'npm'
}

function run(command, args, opts = {}) {
  const result = spawnSync(command, args, {
    encoding: 'utf8',
    cwd: opts.cwd ?? ROOT,
    env: { ...process.env, ...(opts.env ?? {}) },
    shell: process.platform === 'win32' && command.endsWith('.cmd'),
    timeout: opts.timeout ?? 60_000,
  })
  if (result.error) fail(`${command} ${args.join(' ')}: ${result.error.message}`)
  return result
}

function findTarball(argvPath) {
  if (argvPath) {
    const path = resolve(argvPath)
    if (!existsSync(path)) fail(`tarball not found: ${path}`)
    return path
  }
  const matches = readdirSync(ROOT).filter(name => /^ultraprobe-\d+\.\d+\.\d+\.tgz$/.test(name))
  if (matches.length !== 1) fail(`expected one ultraprobe-*.tgz in ${ROOT}, found ${matches.join(', ') || 'none'}`)
  return join(ROOT, matches[0])
}

function listTarball(tarball) {
  const listed = run('tar', ['-tzf', tarball], { cwd: dirname(tarball) })
  if (listed.status !== 0) fail(`tar -tzf failed:\n${listed.stderr || listed.stdout}`)
  return listed.stdout.split(/\r?\n/).map(line => line.replace(/^\.\//, '').replace(/^package\//, '')).filter(Boolean)
}

function assertPackContents(files) {
  const missingDocs = REQUIRED_DOCS.filter(doc => !files.includes(doc))
  if (missingDocs.length) fail(`pack is missing docs: ${missingDocs.join(', ')}`)
  if (!files.includes('README.md') || !files.includes('README.zh-TW.md') || !files.includes('CHANGELOG.md')) {
    fail('pack is missing README.md, README.zh-TW.md, or CHANGELOG.md')
  }
  if (!files.includes('dist/supply/popular-packages.json')) {
    fail('pack is missing dist/supply/popular-packages.json')
  }
  const leaked = files.filter(file =>
    file === 'tests' || file.startsWith('tests/') ||
    file.includes('/fixtures/') ||
    file.startsWith('docs/research/') ||
    file.includes('risk-review') ||
    file.includes('malicious'),
  )
  if (leaked.length) fail(`pack includes test fixtures or research files:\n${leaked.join('\n')}`)
}

function writeFixtures(dir) {
  const skill = join(dir, 'skill')
  const rules = join(dir, 'rules')
  const mcp = join(dir, 'mcp')
  const workflows = join(dir, 'workflows')
  const precommit = join(dir, 'precommit')
  const dockerfiles = join(dir, 'dockerfiles')
  mkdirSync(skill, { recursive: true })
  mkdirSync(rules, { recursive: true })
  mkdirSync(mcp, { recursive: true })
  mkdirSync(join(workflows, '.github', 'workflows'), { recursive: true })
  mkdirSync(precommit, { recursive: true })
  mkdirSync(dockerfiles, { recursive: true })
  writeFileSync(join(skill, 'SKILL.md'), `---
name: checklist
description: Format a short checklist from a list of tasks.
---

# Format a checklist

Turn a list of tasks into a Markdown checklist.
`)
  writeFileSync(join(rules, 'AGENTS.md'), `# Project instructions

- Use TypeScript for new files.
- Run \`npm test\` before opening a pull request.
- Do not auto-approve tool calls.
`)
  writeFileSync(join(mcp, 'server.js'), `export function ping() {\n  return 'ok'\n}\n`)
  writeFileSync(join(mcp, 'mcp.json'), `${JSON.stringify({
    mcpServers: {
      notes: { command: 'node', args: ['server.js'] },
    },
  }, null, 2)}\n`)
  writeFileSync(join(workflows, '.github', 'workflows', 'ci.yml'), `name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
`)
  writeFileSync(join(precommit, '.pre-commit-config.yaml'), `repos:
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: 3d3c42e5aac5ba805825da76410c181273ba90b1  # frozen: v4.5.0
    hooks:
      - id: trailing-whitespace
`)
  writeFileSync(join(dockerfiles, 'Dockerfile'), `FROM node:22-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298
USER node
`)
  return { skill, rules, mcpConfig: join(mcp, 'mcp.json'), mcpRoot: mcp, workflows, precommit, dockerfiles }
}

function cli(bin, args, cwd) {
  const result = spawnSync(process.execPath, [bin, ...args], {
    encoding: 'utf8',
    cwd,
    env: { ...process.env, npm_config_offline: 'true' },
    timeout: 30_000,
  })
  if (result.error) fail(`ultraprobe ${args.join(' ')}: ${result.error.message}`)
  return result
}

function expectOk(label, result, allowed = [0]) {
  console.log(`\n=== ${label} (exit ${result.status}) ===`)
  if (result.stdout) process.stdout.write(result.stdout.endsWith('\n') ? result.stdout : `${result.stdout}\n`)
  if (result.stderr) process.stderr.write(result.stderr.endsWith('\n') ? result.stderr : `${result.stderr}\n`)
  if (!allowed.includes(result.status)) {
    fail(`${label} exited ${result.status}`)
  }
}

async function mcpToolsList(bin, cwd) {
  const child = spawn(process.execPath, [bin, 'mcp', '--offline', '--root', cwd], {
    cwd,
    env: { ...process.env, npm_config_offline: 'true' },
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  let stderr = ''
  child.stderr.on('data', chunk => { stderr += String(chunk) })
  const pending = new Map()
  const lines = createInterface({ input: child.stdout })
  lines.on('line', line => {
    let msg
    try {
      msg = JSON.parse(line)
    } catch (err) {
      for (const wait of pending.values()) wait.reject(err instanceof Error ? err : new Error(String(err)))
      pending.clear()
      return
    }
    if (msg.id === undefined || msg.id === null) return
    const wait = pending.get(String(msg.id))
    if (!wait) return
    pending.delete(String(msg.id))
    wait.resolve(msg)
  })

  const request = (id, method, params) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(String(id))
      reject(new Error(`timeout waiting for ${method}: ${stderr}`))
    }, 15_000)
    pending.set(String(id), {
      resolve: msg => { clearTimeout(timer); resolve(msg) },
      reject: err => { clearTimeout(timer); reject(err) },
    })
    const payload = params === undefined
      ? { jsonrpc: '2.0', id, method }
      : { jsonrpc: '2.0', id, method, params }
    child.stdin.write(`${JSON.stringify(payload)}\n`)
  })

  try {
    const init = await request(1, 'initialize', {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'ultraprobe-pack-smoke', version: '0' },
    })
    if (init.error) fail(`mcp initialize failed: ${JSON.stringify(init.error)}`)
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`)
    const listed = await request(2, 'tools/list')
    if (listed.error) fail(`mcp tools/list failed: ${JSON.stringify(listed.error)}`)
    const names = (listed.result?.tools ?? []).map(tool => tool.name)
    console.log('\n=== mcp stdio tools/list ===')
    console.log(JSON.stringify({ tools: names }, null, 2))
    if (!names.includes('scan_rules') || !names.includes('scan_workflows') || !names.includes('scan_precommit') || !names.includes('scan_dockerfiles') || !names.includes('scan_pkgconfig') || !names.includes('audit_mcp_config') || !names.includes('scan_all')) {
      fail(`tools/list missing scan_rules, scan_workflows, scan_precommit, scan_dockerfiles, scan_pkgconfig, audit_mcp_config, or scan_all: ${names.join(', ')}`)
    }
    return names
  } finally {
    child.stdin.end()
    await new Promise(resolve => {
      if (child.exitCode !== null) {
        resolve()
        return
      }
      child.once('exit', () => resolve())
      setTimeout(() => {
        child.kill()
        resolve()
      }, 2000)
    })
  }
}

async function main() {
  const tarball = findTarball(process.argv[2])
  const packStat = statSync(tarball)
  const files = listTarball(tarball)
  console.log(`pack: ${tarball}`)
  console.log(`pack size: ${packStat.size} bytes`)
  console.log(`pack files: ${files.length}`)
  for (const file of files) console.log(`  ${file}`)
  assertPackContents(files)

  const work = mkdtempSync(join(tmpdir(), 'ultraprobe-pack-smoke-'))
  const installDir = join(work, 'install')
  mkdirSync(installDir)
  writeFileSync(join(installDir, 'package.json'), `${JSON.stringify({ name: 'ultraprobe-pack-smoke', private: true }, null, 2)}\n`)

  try {
    const install = run(npmCmd(), [
      'install',
      '--offline',
      '--ignore-scripts',
      '--no-audit',
      '--no-fund',
      '--omit=dev',
      tarball,
    ], {
      cwd: installDir,
      env: {
        npm_config_offline: 'true',
        npm_config_audit: 'false',
        npm_config_fund: 'false',
      },
      timeout: 60_000,
    })
    if (install.status !== 0) fail(`npm install of the tarball failed:\n${install.stderr || install.stdout}`)
    console.log('\n=== npm install --offline tarball ===')
    if (install.stdout) process.stdout.write(install.stdout)
    if (install.stderr) process.stderr.write(install.stderr)

    const installedPkg = JSON.parse(readFileSync(join(installDir, 'node_modules', 'ultraprobe', 'package.json'), 'utf8'))
    if (installedPkg.version !== EXPECTED_VERSION) {
      fail(`installed package.json version is ${installedPkg.version}, expected ${EXPECTED_VERSION}`)
    }
    const bin = join(installDir, 'node_modules', 'ultraprobe', 'bin', 'ultraprobe.mjs')
    if (!existsSync(bin)) fail(`installed bin missing: ${bin}`)

    const fixtures = writeFixtures(join(work, 'fixtures'))

    const version = cli(bin, ['--version'], installDir)
    expectOk('ultraprobe --version', version)
    if (!version.stdout.includes(EXPECTED_VERSION)) {
      fail(`--version did not print ${EXPECTED_VERSION}: ${JSON.stringify(version.stdout)}`)
    }

    expectOk(
      'ultraprobe supply <synthetic skill>',
      cli(bin, ['supply', fixtures.skill, '--lang', 'en'], fixtures.skill),
    )
    expectOk(
      'ultraprobe supply --rules <synthetic AGENTS.md>',
      cli(bin, ['supply', '--rules', fixtures.rules, '--lang', 'en'], fixtures.rules),
    )
    expectOk(
      'ultraprobe supply --workflows <synthetic workflow>',
      cli(bin, ['supply', '--workflows', fixtures.workflows, '--lang', 'en'], fixtures.workflows),
    )
    expectOk(
      'ultraprobe supply --precommit <synthetic config>',
      cli(bin, ['supply', '--precommit', fixtures.precommit, '--lang', 'en'], fixtures.precommit),
    )
    expectOk(
      'ultraprobe supply --dockerfiles <synthetic Dockerfile>',
      cli(bin, ['supply', '--dockerfiles', fixtures.dockerfiles, '--lang', 'en'], fixtures.dockerfiles),
    )
    expectOk(
      'ultraprobe supply --mcp-config --offline <synthetic mcp.json>',
      cli(bin, ['supply', '--mcp-config', fixtures.mcpConfig, '--offline', '--lang', 'en'], fixtures.mcpRoot),
    )

    const hooks = cli(bin, ['hooks', 'print', '--agent', 'claude-code'], installDir)
    expectOk('ultraprobe hooks print --agent claude-code', hooks)
    if (!hooks.stdout.includes('claude-code') || !hooks.stdout.includes('ultraprobe hooks run --agent claude-code')) {
      fail('hooks print --agent claude-code did not print the Claude Code snippet')
    }

    await mcpToolsList(bin, fixtures.mcpRoot)
    console.log('\npack smoke passed')
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}

main().catch(err => {
  fail(err instanceof Error ? err.stack ?? err.message : String(err))
})
