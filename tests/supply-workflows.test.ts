/**
 * GitHub Actions workflow pin scan. Fixtures are synthetic. No network.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  discoverWorkflowFiles,
  isActionManifest,
  isCompositeActionText,
  isWorkflowFile,
} from '../src/supply/workflows-discover.js'
import { extractUses, scanWorkflows } from '../src/supply/workflows-scan.js'
import { formatSupplyJson, formatSupplySarif, formatSupplyTable } from '../src/supply/report.js'
import { spawnTs } from './fixtures/spawn-ts.js'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), 'fixtures/workflows-scan')
const cli = (...args: string[]) => spawnTs('./run-cli.ts', args)

function git(cwd: string, args: string[]): void {
  const result = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'UltraProbe',
      GIT_AUTHOR_EMAIL: 'test@example.invalid',
      GIT_COMMITTER_NAME: 'UltraProbe',
      GIT_COMMITTER_EMAIL: 'test@example.invalid',
    },
  })
  assert.equal(result.status, 0, result.stderr || result.stdout)
}

function makeRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-workflows-'))
  git(dir, ['init'])
  git(dir, ['config', 'user.email', 'test@example.invalid'])
  git(dir, ['config', 'user.name', 'UltraProbe'])
  git(dir, ['config', 'commit.gpgsign', 'false'])
  return dir
}

function commitAll(dir: string, message: string): void {
  git(dir, ['add', '-A'])
  git(dir, ['commit', '-m', message])
}

describe('workflow discovery', () => {
  it('recognizes workflow and composite action paths, including Windows separators', () => {
    assert.equal(isWorkflowFile('.github/workflows/ci.yml'), true)
    assert.equal(isWorkflowFile('.github/workflows/ci.yaml'), true)
    assert.equal(isWorkflowFile('packages/api/.github/workflows/build.yml'), true)
    assert.equal(isWorkflowFile('.github\\workflows\\ci.yml'), true)
    assert.equal(isWorkflowFile('/repo/.github/workflows/ci.yml'), true)
    assert.equal(isWorkflowFile('.github/workflows/nested/ci.yml'), false)
    assert.equal(isWorkflowFile('README.md'), false)
    assert.equal(isActionManifest('action.yml'), true)
    assert.equal(isActionManifest('pkg\\action.yaml'), true)
    assert.equal(isCompositeActionText('runs:\n  using: composite\n'), true)
    assert.equal(isCompositeActionText('runs:\n  using: node20\n'), false)
  })

  it('finds workflows and composite actions and skips JS actions and node_modules', () => {
    const found = discoverWorkflowFiles(ROOT).files.map(f => f.path.replace(/\\/g, '/'))
    assert.ok(found.includes('unpinned/.github/workflows/ci.yml'))
    assert.ok(found.includes('composite/hello/action.yml'))
    assert.equal(found.includes('js-action/action.yml'), false)

    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-wf-skip-'))
    try {
      mkdirSync(join(dir, '.github', 'workflows'), { recursive: true })
      mkdirSync(join(dir, 'node_modules', 'pkg', '.github', 'workflows'), { recursive: true })
      writeFileSync(join(dir, '.github', 'workflows', 'ci.yml'), 'on: push\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n')
      writeFileSync(join(dir, 'node_modules', 'pkg', '.github', 'workflows', 'ci.yml'), 'on: push\njobs:\n  a:\n    steps:\n      - uses: evil/action@v1\n')
      const paths = discoverWorkflowFiles(dir).files.map(f => f.path)
      assert.deepEqual(paths, ['.github/workflows/ci.yml'])
      const fromGithub = discoverWorkflowFiles(join(dir, '.github')).files.map(f => f.path)
      assert.deepEqual(fromGithub, ['workflows/ci.yml'])
      const fromWorkflows = discoverWorkflowFiles(join(dir, '.github', 'workflows')).files.map(f => f.path)
      assert.deepEqual(fromWorkflows, ['ci.yml'])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('workflow uses: findings', () => {
  it('flags a mutable tag as medium and ignores local ./ actions', () => {
    const report = scanWorkflows(join(ROOT, 'unpinned'))
    const hits = report.findings.filter(f => f.ruleId === 'supply-workflow-unpinned')
    assert.equal(hits.length, 1)
    assert.equal(hits[0]!.severity, 'medium')
    assert.match(hits[0]!.evidence.snippet, /actions\/checkout@v4/)
    assert.equal(report.findings.some(f => f.evidence.snippet.includes('./.github/actions/local')), false)
  })

  it('flags main and master branch pins as high', () => {
    const report = scanWorkflows(join(ROOT, 'branch'))
    const hits = report.findings.filter(f => f.ruleId === 'supply-workflow-branch')
    assert.equal(hits.length, 2)
    assert.ok(hits.every(f => f.severity === 'high'))
  })

  it('flags docker:// images without a digest as medium', () => {
    const report = scanWorkflows(join(ROOT, 'docker'))
    const hits = report.findings.filter(f => f.ruleId === 'supply-workflow-docker')
    assert.equal(hits.length, 1)
    assert.equal(hits[0]!.severity, 'medium')
    assert.match(hits[0]!.evidence.snippet, /docker:\/\/alpine:3.18/)
  })

  it('flags a SHA pin without a trailing comment as low', () => {
    const report = scanWorkflows(join(ROOT, 'sha-comment'))
    const hits = report.findings.filter(f => f.ruleId === 'supply-workflow-sha-comment')
    assert.equal(hits.length, 1)
    assert.equal(hits[0]!.severity, 'low')
    assert.equal(report.findings.some(f => f.evidence.snippet.includes('# v7.2.0')), false)
  })

  it('escalates a mutable tag to high on pull_request_target', () => {
    const report = scanWorkflows(join(ROOT, 'pr-target'))
    const hit = report.findings.find(f => f.ruleId === 'supply-workflow-unpinned')
    assert.ok(hit)
    assert.equal(hit!.severity, 'high')
    assert.match(hit!.description.en, /pull_request_target/)
  })

  it('keeps pull_request_target high with four-space indent or a quoted on key', () => {
    for (const name of ['pr-target-indent.yml', 'quoted-on.yml'] as const) {
      const report = scanWorkflows(join(ROOT, 'realworld/.github/workflows', name))
      const hit = report.findings.find(f => f.ruleId === 'supply-workflow-unpinned')
      assert.ok(hit, name)
      assert.equal(hit!.severity, 'high', name)
    }
  })

  it('ignores repository-root $/ local actions and still flags a mutable tag beside them', () => {
    const report = scanWorkflows(join(ROOT, 'realworld/.github/workflows/dollar-local.yml'))
    assert.equal(report.findings.some(f => f.evidence.snippet.includes('$/.github/actions/setup')), false)
    const hits = report.findings.filter(f => f.ruleId === 'supply-workflow-unpinned')
    assert.equal(hits.length, 1)
    assert.match(hits[0]!.evidence.snippet, /actions\/checkout@v4/)
  })

  it('treats SHA pins with #v4 or # v4.1.1 comments as clean', () => {
    const report = scanWorkflows(join(ROOT, 'realworld/.github/workflows/sha-hash-comment.yml'))
    assert.equal(report.findings.filter(f => f.ruleId === 'supply-workflow-sha-comment').length, 0)
    assert.equal(report.findings.filter(f => f.ruleId.startsWith('supply-workflow-') && f.ruleId !== 'supply-workflow-permissions-missing').length, 0)
  })

  it('resolves YAML anchors and aliases on uses: lines', () => {
    const refs = extractUses([
      'jobs:',
      '  pin:',
      '    steps:',
      '      - uses: &pinned actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v4',
      '      - uses: *pinned',
      '      - uses: &tagged actions/setup-node@v4',
      '      - uses: *tagged',
      '',
    ].join('\n'))
    assert.deepEqual(refs.map(r => r.value), [
      'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
      'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
      'actions/setup-node@v4',
      'actions/setup-node@v4',
    ])
    const report = scanWorkflows(join(ROOT, 'realworld/.github/workflows/anchors.yml'))
    assert.equal(report.findings.filter(f => f.ruleId === 'supply-workflow-sha-comment').length, 0)
    const tags = report.findings.filter(f => f.ruleId === 'supply-workflow-unpinned')
    assert.equal(tags.length, 2)
    assert.ok(tags.every(f => f.evidence.snippet.includes('setup-node@v4') || f.evidence.snippet.includes('*tagged')))
  })

  it('reports a matrix uses: expression as unpinned and a reusable workflow tag as unpinned', () => {
    const expression = scanWorkflows(join(ROOT, 'realworld/.github/workflows/expression.yml'))
    const exprHit = expression.findings.find(f => f.ruleId === 'supply-workflow-unpinned')
    assert.ok(exprHit)
    assert.equal(exprHit!.severity, 'medium')
    assert.match(exprHit!.evidence.snippet, /\$\{\{\s*matrix\.action\s*\}\}/)

    const reusable = scanWorkflows(join(ROOT, 'realworld/.github/workflows/reusable.yml'))
    const reuseHit = reusable.findings.find(f => f.ruleId === 'supply-workflow-unpinned')
    assert.ok(reuseHit)
    assert.equal(reuseHit!.severity, 'medium')
    assert.match(reuseHit!.evidence.snippet, /example\/repo\/\.github\/workflows\/ci\.yml@v1/)

    const risky = scanWorkflows(join(ROOT, 'realworld/.github/workflows/reusable-pr-target.yml'))
    const riskyHit = risky.findings.find(f => f.ruleId === 'supply-workflow-unpinned')
    assert.ok(riskyHit)
    assert.equal(riskyHit!.severity, 'high')
  })

  it('reads pull_request_target from a CRLF workflow', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-wf-crlf-'))
    try {
      mkdirSync(join(dir, '.github', 'workflows'), { recursive: true })
      writeFileSync(join(dir, '.github', 'workflows', 'ci.yml'), [
        'name: CI',
        'on:',
        '  pull_request_target:',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '',
      ].join('\r\n'))
      const report = scanWorkflows(dir)
      const hit = report.findings.find(f => f.ruleId === 'supply-workflow-unpinned')
      assert.ok(hit)
      assert.equal(hit!.severity, 'high')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('escalates a mutable tag to high on workflow_run, write permissions, or job secrets', () => {
    for (const name of ['workflow-run', 'write-perms', 'secrets'] as const) {
      const report = scanWorkflows(join(ROOT, name))
      const hit = report.findings.find(f => f.ruleId === 'supply-workflow-unpinned')
      assert.ok(hit, name)
      assert.equal(hit!.severity, 'high', name)
    }
  })

  it('scans composite action.yml files and leaves a fully pinned workflow clean', () => {
    const composite = scanWorkflows(join(ROOT, 'composite'))
    assert.ok(composite.findings.some(f => f.ruleId === 'supply-workflow-unpinned'))
    const pinned = scanWorkflows(join(ROOT, 'pinned'))
    assert.equal(pinned.findings.length, 0)
    assert.equal(pinned.workflows?.files, 1)
  })

  it('does not treat uses: text inside a run block as a live reference', () => {
    const refs = extractUses([
      'jobs:',
      '  build:',
      '    steps:',
      '      - run: |',
      '          echo uses: actions/checkout@v4',
      '      - uses: actions/checkout@v4',
      '',
    ].join('\n'))
    assert.equal(refs.length, 1)
    assert.equal(refs[0]!.value, 'actions/checkout@v4')
  })

  it('stays offline and never calls fetch', () => {
    const original = globalThis.fetch
    globalThis.fetch = (() => {
      throw new Error('network call during workflow scan')
    }) as typeof fetch
    try {
      const report = scanWorkflows(join(ROOT, 'unpinned'))
      assert.ok(report.findings.length > 0)
    } finally {
      globalThis.fetch = original
    }
  })

  it('normalizes Windows-style discovered paths to forward slashes', () => {
    const report = scanWorkflows(join(ROOT, 'windows'))
    assert.ok(report.items.every(item => !item.path.includes('\\')))
    assert.ok(report.findings.every(f => !f.evidence.file.includes('\\')))
  })
})

describe('workflow --base diff', () => {
  it('reports only uses: lines added or changed versus base', () => {
    const dir = makeRepo()
    try {
      mkdirSync(join(dir, '.github', 'workflows'), { recursive: true })
      writeFileSync(join(dir, '.github', 'workflows', 'ci.yml'), [
        'name: CI',
        'on: push',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - uses: actions/setup-node@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7',
        '',
      ].join('\n'))
      commitAll(dir, 'base')
      writeFileSync(join(dir, '.github', 'workflows', 'ci.yml'), [
        'name: CI',
        'on: push',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - uses: actions/setup-node@v4',
        '',
      ].join('\n'))
      const full = scanWorkflows(dir)
      assert.equal(full.findings.filter(f => f.ruleId === 'supply-workflow-unpinned').length, 2)
      const diff = scanWorkflows(dir, { base: 'HEAD' })
      const unpinned = diff.findings.filter(f => f.ruleId === 'supply-workflow-unpinned')
      assert.equal(unpinned.length, 1)
      assert.match(unpinned[0]!.evidence.snippet, /setup-node@v4/)
      assert.equal(diff.workflows?.compare, 'working tree')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('rejects a dashed --base before calling git', () => {
    const result = cli('supply', '--workflows', '--base', '--output=x')
    assert.equal(result.code, 2)
    assert.match(result.err, /--base/)
    assert.match(result.err, /does not start with '-'/)
  })
})

describe('supply --workflows CLI', () => {
  it('supports table, json, sarif, languages, fail-on, and baseline flags', () => {
    const clean = cli('supply', '--workflows', join(ROOT, 'pinned'), '--lang', 'en')
    assert.equal(clean.code, 0, clean.err)
    assert.match(clean.out, /workflow scan/)
    assert.match(clean.out, /Workflow files: 1/)

    const medium = cli('supply', '--workflows', join(ROOT, 'unpinned'), '--lang', 'en')
    assert.equal(medium.code, 0, medium.err)
    assert.match(medium.out, /supply-workflow-unpinned/)

    const gated = cli('supply', '--workflows', join(ROOT, 'unpinned'), '--fail-on', 'medium', '--lang', 'en')
    assert.equal(gated.code, 1, gated.err)

    const high = cli('supply', '--workflows', join(ROOT, 'pr-target'), '--lang', 'en')
    assert.equal(high.code, 1, high.err)

    const json = cli('supply', '--workflows', join(ROOT, 'branch'), '-o', 'json')
    assert.equal(json.code, 1, json.err)
    const parsed = JSON.parse(json.out) as { workflows: { files: number }; findings: unknown[] }
    assert.equal(parsed.workflows.files, 1)

    const sarif = cli('supply', '--workflows', join(ROOT, 'branch'), '-o', 'sarif', '--lang', 'zh-TW')
    assert.equal(sarif.code, 1, sarif.err)
    assert.equal(JSON.parse(sarif.out).version, '2.1.0')

    const zh = cli('supply', '--workflows', join(ROOT, 'pinned'), '--lang', 'zh-TW')
    assert.equal(zh.code, 0, zh.err)
    assert.match(zh.out, /工作流程掃描/)

    const combo = cli('supply', '--workflows', '--rules')
    assert.equal(combo.code, 2)

    const missing = cli('supply', '--workflows', join(ROOT, 'does-not-exist'))
    assert.equal(missing.code, 2)
  })

  it('formats JSON and SARIF from the same report', () => {
    const report = scanWorkflows(join(ROOT, 'sha-comment'))
    const json = JSON.parse(formatSupplyJson(report)) as { workflows: { files: number } }
    assert.equal(json.workflows.files, 1)
    const sarif = JSON.parse(formatSupplySarif(report)) as { runs: Array<{ results: unknown[]; properties?: { workflows?: unknown } }> }
    assert.ok(sarif.runs[0]!.results.length > 0)
    assert.ok(sarif.runs[0]!.properties?.workflows)
    assert.match(formatSupplyTable(report, 'en'), /workflow scan/)
  })

  it('accepts --offline because the scan never uses the network', () => {
    const result = cli('supply', '--workflows', join(ROOT, 'pinned'), '--offline', '--lang', 'en')
    assert.equal(result.code, 0, result.err)
  })

  it('honors --baseline for workflow findings', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-wf-base-'))
    try {
      mkdirSync(join(dir, '.github', 'workflows'), { recursive: true })
      writeFileSync(join(dir, '.github', 'workflows', 'ci.yml'), [
        'name: CI',
        'on:',
        '  pull_request_target:',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '',
      ].join('\n'))
      const baseline = join(dir, 'baseline.json')
      const written = spawnTs('./run-cli.ts', ['supply', '--workflows', dir, '--update-baseline', '--baseline', baseline, '--lang', 'en'])
      assert.equal(written.code, 0, written.err)
      const gated = spawnTs('./run-cli.ts', ['supply', '--workflows', dir, '--baseline', baseline, '--lang', 'en', '-o', 'json'])
      assert.equal(gated.code, 0, gated.err)
      const parsed = JSON.parse(gated.out) as { summary: { baselined?: number }; findings: Array<{ baselined?: boolean }> }
      assert.ok((parsed.summary.baselined ?? 0) >= 1)
      assert.ok(parsed.findings.some(f => f.baselined === true))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
