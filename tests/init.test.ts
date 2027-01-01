/**
 * ultraprobe init — detection, dry-run, overwrite guards, backups, and workflow YAML.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { detectInitRepo } from '../src/init/detect.js'
import { applyInit, planInit } from '../src/init/plan.js'
import { actionYmlInputs, renderInitWorkflow, workflowWithInputs } from '../src/init/workflow.js'
import { spawnTs } from './fixtures/spawn-ts.js'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const ACTION_YML = readFileSync(join(ROOT, 'action.yml'), 'utf8')

function tempRepo(): string {
  return mkdtempSync(join(tmpdir(), 'ultraprobe-init-'))
}

function writeTree(root: string): void {
  mkdirSync(join(root, '.cursor'), { recursive: true })
  mkdirSync(join(root, '.github', 'workflows'), { recursive: true })
  writeFileSync(join(root, 'AGENTS.md'), '# Project instructions\n\nUse TypeScript.\n')
  writeFileSync(join(root, '.cursor', 'mcp.json'), `${JSON.stringify({ mcpServers: { local: { command: 'node', args: ['server.js'] } } }, null, 2)}\n`)
  writeFileSync(join(root, 'package.json'), `${JSON.stringify({ name: 'demo', private: true }, null, 2)}\n`)
  writeFileSync(join(root, 'package-lock.json'), `${JSON.stringify({ name: 'demo', lockfileVersion: 3, packages: {} }, null, 2)}\n`)
  writeFileSync(join(root, 'pyproject.toml'), '[project]\nname = "demo"\n')
  writeFileSync(join(root, '.github', 'workflows', 'ci.yml'), 'name: CI\non: push\n')
}

function listRel(root: string, prefix = ''): string[] {
  const out: string[] = []
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name
    if (entry.isDirectory()) out.push(...listRel(join(root, entry.name), rel))
    else out.push(rel)
  }
  return out.sort()
}

/** Minimal parse of the generated workflow: required keys and a with-block. */
function parseGeneratedWorkflow(yaml: string): { uses: string; inputs: string[]; permissions: string[] } {
  assert.match(yaml, /^name: UltraProbe$/m)
  assert.match(yaml, /^on:$/m)
  assert.match(yaml, /^permissions:$/m)
  assert.match(yaml, /^jobs:$/m)
  assert.doesNotMatch(yaml, /\t/)
  const uses = yaml.match(/uses: (ppcvote\/ultraprobe@v\d+)/)
  assert.ok(uses, 'workflow must pin the composite Action to a major tag')
  const permissions = [...yaml.matchAll(/^  ([a-z-]+): (read|write)$/gm)].map(match => match[1])
  return { uses: uses[1], inputs: workflowWithInputs(yaml), permissions }
}

describe('init detection', () => {
  it('finds instruction files, repo-local MCP configs, manifests, lockfiles, and workflows', () => {
    const dir = tempRepo()
    try {
      writeTree(dir)
      const detected = detectInitRepo(dir)
      assert.deepEqual(detected.instructionFiles, ['AGENTS.md'])
      assert.deepEqual(detected.mcpConfigs, ['.cursor/mcp.json'])
      assert.ok(detected.manifests.includes('package.json'))
      assert.ok(detected.manifests.includes('package-lock.json'))
      assert.ok(detected.manifests.includes('pyproject.toml'))
      assert.deepEqual(detected.lockfiles, ['package-lock.json'])
      assert.deepEqual(detected.workflows, ['.github/workflows/ci.yml'])
      assert.deepEqual(detected.pkgconfigFiles, ['pyproject.toml'])
      assert.deepEqual(detected.precommitFiles, [])
      assert.equal(detected.existingWorkflow, false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('does not treat a home-directory MCP file as repo-local', () => {
    const dir = tempRepo()
    try {
      writeFileSync(join(dir, 'README.md'), 'hello\n')
      const detected = detectInitRepo(dir)
      assert.deepEqual(detected.mcpConfigs, [])
      assert.equal(detected.lockfiles.length, 0)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('sets scan inputs from detection and keeps pr-comment false', () => {
    const dir = tempRepo()
    try {
      writeTree(dir)
      const plan = planInit({ path: dir, lang: 'en' })
      assert.equal(plan.inputs['scan-deps'], true)
      assert.equal(plan.inputs['scan-rules'], true)
      assert.equal(plan.inputs['scan-mcp-config'], true)
      assert.equal(plan.inputs['scan-workflows'], true)
      assert.equal(plan.inputs['scan-dockerfiles'], false)
      assert.equal(plan.inputs['scan-precommit'], false)
      assert.equal(plan.inputs['scan-pkgconfig'], true)
      assert.equal(plan.inputs['pr-comment'], false)
      assert.equal(plan.actionRef, 'ppcvote/ultraprobe@v2')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('leaves scan-deps off when only a manifest exists', () => {
    const dir = tempRepo()
    try {
      writeFileSync(join(dir, 'package.json'), `${JSON.stringify({ name: 'demo' })}\n`)
      const plan = planInit({ path: dir, lang: 'en' })
      assert.equal(plan.inputs['scan-deps'], false)
      assert.equal(plan.inputs['scan-workflows'], false)
      assert.equal(plan.inputs['scan-dockerfiles'], false)
      assert.equal(plan.inputs['scan-precommit'], false)
      assert.equal(plan.inputs['scan-pkgconfig'], false)
      assert.equal(plan.detected.manifests.includes('package.json'), true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('sets scan-workflows only when .github/workflows files exist', () => {
    const withWorkflows = tempRepo()
    const withoutWorkflows = tempRepo()
    try {
      mkdirSync(join(withWorkflows, '.github', 'workflows'), { recursive: true })
      writeFileSync(join(withWorkflows, '.github', 'workflows', 'ci.yml'), 'name: CI\non: push\n')
      const enabled = planInit({ path: withWorkflows, lang: 'en' })
      assert.equal(enabled.inputs['scan-workflows'], true)
      assert.equal(enabled.inputs['scan-rules'], false)
      assert.match(enabled.files[0]?.content ?? '', /scan-workflows: 'true'/)
      const dryEn = spawnTs('./run-cli.ts', ['init', withWorkflows, '--lang', 'en'])
      assert.equal(dryEn.code, 0, dryEn.err)
      assert.match(dryEn.out, /scan-workflows is enabled/)
      const dryZh = spawnTs('./run-cli.ts', ['init', withWorkflows, '--lang', 'zh-TW'])
      assert.equal(dryZh.code, 0, dryZh.err)
      assert.match(dryZh.out, /因此開啟 scan-workflows/)

      writeFileSync(join(withoutWorkflows, 'README.md'), 'hello\n')
      const disabled = planInit({ path: withoutWorkflows, lang: 'en' })
      assert.equal(disabled.inputs['scan-workflows'], false)
      assert.equal(disabled.inputs['scan-rules'], true)
      assert.match(disabled.files[0]?.content ?? '', /scan-workflows: 'false'/)
    } finally {
      rmSync(withWorkflows, { recursive: true, force: true })
      rmSync(withoutWorkflows, { recursive: true, force: true })
    }
  })

  it('sets scan-dockerfiles only when a Dockerfile or Containerfile exists', () => {
    const withDockerfile = tempRepo()
    const withoutDockerfile = tempRepo()
    try {
      writeFileSync(join(withDockerfile, 'Dockerfile'), 'FROM scratch\nUSER nobody\n')
      const enabled = planInit({ path: withDockerfile, lang: 'en' })
      assert.equal(enabled.inputs['scan-dockerfiles'], true)
      assert.equal(enabled.inputs['scan-rules'], false)
      assert.match(enabled.files[0]?.content ?? '', /scan-dockerfiles: 'true'/)
      const dryEn = spawnTs('./run-cli.ts', ['init', withDockerfile, '--lang', 'en'])
      assert.equal(dryEn.code, 0, dryEn.err)
      assert.match(dryEn.out, /scan-dockerfiles is enabled/)
      const dryZh = spawnTs('./run-cli.ts', ['init', withDockerfile, '--lang', 'zh-TW'])
      assert.equal(dryZh.code, 0, dryZh.err)
      assert.match(dryZh.out, /因此開啟 scan-dockerfiles/)

      writeFileSync(join(withoutDockerfile, 'README.md'), 'hello\n')
      const disabled = planInit({ path: withoutDockerfile, lang: 'en' })
      assert.equal(disabled.inputs['scan-dockerfiles'], false)
      assert.equal(disabled.inputs['scan-rules'], true)
      assert.match(disabled.files[0]?.content ?? '', /scan-dockerfiles: 'false'/)
    } finally {
      rmSync(withDockerfile, { recursive: true, force: true })
      rmSync(withoutDockerfile, { recursive: true, force: true })
    }
  })

  it('sets scan-precommit only when a pre-commit config exists', () => {
    const withPrecommit = tempRepo()
    const withoutPrecommit = tempRepo()
    try {
      writeFileSync(join(withPrecommit, '.pre-commit-config.yaml'), 'repos: []\n')
      const enabled = planInit({ path: withPrecommit, lang: 'en' })
      assert.equal(enabled.inputs['scan-precommit'], true)
      assert.equal(enabled.inputs['scan-rules'], false)
      assert.match(enabled.files[0]?.content ?? '', /scan-precommit: 'true'/)
      const dryEn = spawnTs('./run-cli.ts', ['init', withPrecommit, '--lang', 'en'])
      assert.equal(dryEn.code, 0, dryEn.err)
      assert.match(dryEn.out, /scan-precommit is enabled/)
      const dryZh = spawnTs('./run-cli.ts', ['init', withPrecommit, '--lang', 'zh-TW'])
      assert.equal(dryZh.code, 0, dryZh.err)
      assert.match(dryZh.out, /因此開啟 scan-precommit/)

      writeFileSync(join(withoutPrecommit, 'README.md'), 'hello\n')
      const disabled = planInit({ path: withoutPrecommit, lang: 'en' })
      assert.equal(disabled.inputs['scan-precommit'], false)
      assert.equal(disabled.inputs['scan-rules'], true)
      assert.match(disabled.files[0]?.content ?? '', /scan-precommit: 'false'/)
    } finally {
      rmSync(withPrecommit, { recursive: true, force: true })
      rmSync(withoutPrecommit, { recursive: true, force: true })
    }
  })

  it('sets scan-pkgconfig only when a supported package-manager config exists', () => {
    const withNpmrc = tempRepo()
    const withoutPkgconfig = tempRepo()
    try {
      writeFileSync(join(withNpmrc, '.npmrc'), 'registry=https://registry.npmjs.org/\n')
      const enabled = planInit({ path: withNpmrc, lang: 'en' })
      assert.equal(enabled.inputs['scan-pkgconfig'], true)
      assert.equal(enabled.inputs['scan-rules'], false)
      assert.deepEqual(enabled.detected.pkgconfigFiles, ['.npmrc'])
      assert.match(enabled.files[0]?.content ?? '', /scan-pkgconfig: 'true'/)
      const dryEn = spawnTs('./run-cli.ts', ['init', withNpmrc, '--lang', 'en'])
      assert.equal(dryEn.code, 0, dryEn.err)
      assert.match(dryEn.out, /scan-pkgconfig is enabled/)
      const dryZh = spawnTs('./run-cli.ts', ['init', withNpmrc, '--lang', 'zh-TW'])
      assert.equal(dryZh.code, 0, dryZh.err)
      assert.match(dryZh.out, /因此開啟 scan-pkgconfig/)

      writeFileSync(join(withoutPkgconfig, 'README.md'), 'hello\n')
      const disabled = planInit({ path: withoutPkgconfig, lang: 'en' })
      assert.equal(disabled.inputs['scan-pkgconfig'], false)
      assert.equal(disabled.inputs['scan-rules'], true)
      assert.match(disabled.files[0]?.content ?? '', /scan-pkgconfig: 'false'/)
    } finally {
      rmSync(withNpmrc, { recursive: true, force: true })
      rmSync(withoutPkgconfig, { recursive: true, force: true })
    }
  })
})

describe('init dry-run and writes', () => {
  it('dry-run writes nothing and prints the workflow', () => {
    const dir = tempRepo()
    try {
      writeTree(dir)
      const before = listRel(dir)
      const result = spawnTs('./run-cli.ts', ['init', dir, '--lang', 'en'])
      assert.equal(result.code, 0, result.err)
      assert.match(result.out, /Dry run/)
      assert.match(result.out, /Would write \.github\/workflows\/ultraprobe\.yml/)
      assert.match(result.out, /uses: ppcvote\/ultraprobe@v2/)
      assert.match(result.out, /scan-deps: 'true'/)
      assert.match(result.out, /scan-workflows: 'true'/)
      assert.match(result.out, /scan-workflows is enabled/)
      assert.match(result.out, /pr-comment: 'false'/)
      assert.deepEqual(listRel(dir), before)
      assert.equal(existsSync(join(dir, '.github', 'workflows', 'ultraprobe.yml')), false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('--write creates the workflow and still refuses to overwrite without --force', () => {
    const dir = tempRepo()
    try {
      writeTree(dir)
      const first = spawnTs('./run-cli.ts', ['init', dir, '--write', '--lang', 'en'])
      assert.equal(first.code, 0, first.err)
      const dest = join(dir, '.github', 'workflows', 'ultraprobe.yml')
      const original = readFileSync(dest, 'utf8')
      assert.match(original, /scan-mcp-config: 'true'/)

      writeFileSync(dest, 'name: keep-me\n')
      const blocked = spawnTs('./run-cli.ts', ['init', dir, '--write', '--lang', 'en'])
      assert.equal(blocked.code, 2)
      assert.match(blocked.err, /already exists/)
      assert.equal(readFileSync(dest, 'utf8'), 'name: keep-me\n')
      assert.equal(existsSync(`${dest}.ultraprobe-bak`), false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('--force backs up the existing workflow before overwriting', () => {
    const dir = tempRepo()
    try {
      writeTree(dir)
      const dest = join(dir, '.github', 'workflows', 'ultraprobe.yml')
      writeFileSync(dest, 'name: old-workflow\n')
      const forced = applyInit({ path: dir, write: true, force: true, lang: 'en' })
      assert.equal(forced.files[0]?.action, 'overwrite')
      assert.equal(readFileSync(`${dest}.ultraprobe-bak`, 'utf8'), 'name: old-workflow\n')
      assert.match(readFileSync(dest, 'utf8'), /uses: ppcvote\/ultraprobe@v2/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('init workflow YAML', () => {
  it('parses and only uses inputs that exist in action.yml', () => {
    const dir = tempRepo()
    try {
      writeTree(dir)
      const yaml = renderInitWorkflow(detectInitRepo(dir), 'zh-TW')
      const parsed = parseGeneratedWorkflow(yaml)
      const allowed = new Set(actionYmlInputs(ACTION_YML))
      assert.ok(allowed.size > 0)
      for (const name of parsed.inputs) {
        assert.ok(allowed.has(name), `generated input ${name} is not in action.yml`)
      }
      assert.deepEqual(parsed.inputs, ['scan-deps', 'scan-rules', 'scan-mcp-config', 'scan-workflows', 'scan-dockerfiles', 'scan-precommit', 'scan-pkgconfig', 'pr-comment', 'summary-lang'])
      assert.equal(parsed.uses, 'ppcvote/ultraprobe@v2')
      assert.deepEqual(parsed.permissions, ['contents', 'actions', 'security-events'])
      assert.match(yaml, /summary-lang: zh-TW/)
      assert.match(yaml, /contents: read/)
      assert.doesNotMatch(yaml, /pull-requests: write/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('init CLI flags', () => {
  it('prints JSON for -o json', () => {
    const dir = tempRepo()
    try {
      writeTree(dir)
      const result = spawnTs('./run-cli.ts', ['init', dir, '-o', 'json', '--lang', 'en'])
      assert.equal(result.code, 0, result.err)
      const body = JSON.parse(result.out) as { dryRun: boolean; files: { content: string }[]; inputs: { 'pr-comment': boolean } }
      assert.equal(body.dryRun, true)
      assert.equal(body.inputs['pr-comment'], false)
      assert.match(body.files[0]?.content ?? '', /ppcvote\/ultraprobe@v2/)
      assert.equal(existsSync(join(dir, '.github', 'workflows', 'ultraprobe.yml')), false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('prints Traditional Chinese dry-run text', () => {
    const dir = tempRepo()
    try {
      const result = spawnTs('./run-cli.ts', ['init', dir, '--lang', 'zh-TW'])
      assert.equal(result.code, 0, result.err)
      assert.match(result.out, /試跑/)
      assert.match(result.out, /將寫入/)
      assert.match(result.out, /scan-workflows: 'false'/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('--hooks claude-code delegates to the existing installer and stays dry-run by default', () => {
    const dir = tempRepo()
    try {
      const result = spawnTs('./run-cli.ts', ['init', dir, '--hooks', 'claude-code', '--lang', 'en'])
      assert.equal(result.code, 0, result.err)
      assert.match(result.out, /ultraprobe hooks run --agent claude-code/)
      assert.equal(existsSync(join(dir, '.claude', 'settings.json')), false)
      assert.equal(existsSync(join(dir, '.github', 'workflows', 'ultraprobe.yml')), false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('--write --hooks claude-code installs project hooks through the existing installer', () => {
    const dir = tempRepo()
    try {
      const result = spawnTs('./run-cli.ts', ['init', dir, '--write', '--hooks', 'claude-code', '--lang', 'en'])
      assert.equal(result.code, 0, result.err)
      const settings = JSON.parse(readFileSync(join(dir, '.claude', 'settings.json'), 'utf8')) as {
        hooks: { PreToolUse: { hooks: { command: string }[] }[] }
      }
      assert.ok(settings.hooks.PreToolUse.some(group =>
        group.hooks.some(handler => handler.command === 'ultraprobe hooks run --agent claude-code')))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
