/**
 * Offline workflow hardening findings. Fixtures are synthetic. No network.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { scanWorkflows, scanWorkflowContent } from '../src/supply/workflows-scan.js'
import { workflowTriggerNames } from '../src/supply/workflows-harden.js'
import { runAgentHook } from '../src/hooks/run.js'
import { spawnTs } from './fixtures/spawn-ts.js'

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

function writeWorkflow(dir: string, name: string, body: string): void {
  mkdirSync(join(dir, '.github', 'workflows'), { recursive: true })
  writeFileSync(join(dir, '.github', 'workflows', name), body)
}

function scanText(body: string) {
  const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-wf-harden-'))
  try {
    writeWorkflow(dir, 'ci.yml', body)
    return scanWorkflows(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const SHA = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1'

describe('workflow trigger parsing', () => {
  it('reads list, map, string, quoted, and indented on: forms', () => {
    assert.equal(workflowTriggerNames('on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n').has('pull_request_target'), true)
    assert.equal(workflowTriggerNames('on: [push, pull_request_target]\n').has('pull_request_target'), true)
    assert.equal(workflowTriggerNames('on:\n  pull_request_target:\n    types: [opened]\n').has('pull_request_target'), true)
    assert.equal(workflowTriggerNames('"on":\n  pull_request_target:\n').has('pull_request_target'), true)
    assert.equal(workflowTriggerNames('on:\n    pull_request_target:\n        types:\n            - opened\n').has('pull_request_target'), true)
    assert.equal(workflowTriggerNames('on: { pull_request_target: { types: [opened] } }\n').has('pull_request_target'), true)
  })
})

describe('untrusted checkout findings', () => {
  it('flags pull_request_target checkout of PR head followed by npm ci as high', () => {
    const report = scanText([
      'name: Build',
      'on:',
      '  pull_request_target:',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
      '      - run: npm ci',
      '',
    ].join('\n'))
    const hit = report.findings.find(f => f.ruleId === 'supply-workflow-untrusted-checkout')
    assert.ok(hit)
    assert.equal(hit!.severity, 'high')
    assert.equal(hit!.evidence.line, 12)
    assert.match(hit!.evidence.snippet, /pull_request\.head\.sha/)
  })

  it('keeps the checkout ref line after a prior run block scalar', () => {
    const report = scanText([
      'name: Build',
      'on: pull_request_target',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: |',
      '          echo prep',
      `      - uses: ${SHA}`,
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
      '      - run: npm ci',
      '',
    ].join('\n'))
    const hit = report.findings.find(f => f.ruleId === 'supply-workflow-untrusted-checkout')
    assert.ok(hit)
    assert.equal(hit!.evidence.line, 13)
    assert.match(hit!.evidence.snippet, /pull_request\.head\.sha/)
  })

  it('raises untrusted checkout to critical when the job has secrets or write permissions', () => {
    const secrets = scanText([
      'name: Build',
      'on: pull_request_target',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '        with:',
      '          ref: ${{ github.head_ref }}',
      '      - run: npm test',
      '        env:',
      '          TOKEN: ${{ secrets.NPM_TOKEN }}',
      '',
    ].join('\n'))
    assert.equal(secrets.findings.find(f => f.ruleId === 'supply-workflow-untrusted-checkout')?.severity, 'critical')

    const write = scanText([
      'name: Build',
      'on:',
      '  workflow_run:',
      '    workflows: [CI]',
      '    types: [completed]',
      'permissions:',
      '  contents: write',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '        with:',
      '          ref: ${{ github.event.workflow_run.head_sha }}',
      '      - run: npm ci',
      '',
    ].join('\n'))
    assert.equal(write.findings.find(f => f.ruleId === 'supply-workflow-untrusted-checkout')?.severity, 'critical')
  })

  it('does not flag pull_request_target that only labels without checking out head', () => {
    const report = scanText([
      'name: Label',
      'on: pull_request_target',
      'permissions:',
      '  pull-requests: write',
      'jobs:',
      '  label:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/labeler@v5',
      '',
    ].join('\n'))
    assert.equal(report.findings.some(f => f.ruleId === 'supply-workflow-untrusted-checkout'), false)
  })

  it('flags issue_comment checkout of refs/pull head or merge followed by a build', () => {
    for (const ref of ['head', 'merge'] as const) {
      const report = scanText([
        'name: Comment build',
        'on: issue_comment',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        `      - uses: ${SHA}`,
        '        with:',
        `          ref: refs/pull/\${{ github.event.issue.number }}/${ref}`,
        '      - run: npm ci',
        '',
      ].join('\n'))
      const hit = report.findings.find(f => f.ruleId === 'supply-workflow-untrusted-checkout')
      assert.ok(hit, ref)
      assert.equal(hit!.severity, 'high', ref)
    }
  })

  it('flags pull_request_review_comment checkout of refs/pull/head followed by tests', () => {
    const report = scanText([
      'name: Review build',
      'on: pull_request_review_comment',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '        with:',
      '          ref: refs/pull/${{ github.event.pull_request.number }}/head',
      '      - run: npm test',
      '',
    ].join('\n'))
    assert.equal(report.findings.find(f => f.ruleId === 'supply-workflow-untrusted-checkout')?.severity, 'high')
  })

  it('flags gh pr checkout and git fetch pull/ checkout run steps on issue_comment', () => {
    const gh = scanText([
      'name: GH checkout',
      'on: issue_comment',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '      - run: gh pr checkout ${{ github.event.issue.number }}',
      '      - run: npm ci',
      '',
    ].join('\n'))
    assert.equal(gh.findings.find(f => f.ruleId === 'supply-workflow-untrusted-checkout')?.severity, 'high')

    const fetch = scanText([
      'name: Fetch checkout',
      'on: issue_comment',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: git fetch origin pull/${{ github.event.issue.number }}/head',
      '      - run: git checkout FETCH_HEAD',
      '      - run: npm test',
      '',
    ].join('\n'))
    assert.equal(fetch.findings.find(f => f.ruleId === 'supply-workflow-untrusted-checkout')?.severity, 'high')
  })

  it('does not flag an issue_comment workflow that only comments or labels', () => {
    const report = scanText([
      'name: Comment only',
      'on: issue_comment',
      'permissions:',
      '  pull-requests: write',
      '  issues: write',
      'jobs:',
      '  reply:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/github-script@v7',
      '        with:',
      '          script: github.rest.issues.createComment({ issue_number: context.issue.number, owner: context.repo.owner, repo: context.repo.repo, body: "ok" })',
      '',
    ].join('\n'))
    assert.equal(report.findings.some(f => f.ruleId === 'supply-workflow-untrusted-checkout'), false)
  })

  it('does not flag pull_request plus workflow_run checking out the pull_request head', () => {
    const report = scanText([
      'name: Cache rebuild',
      'on:',
      '  pull_request:',
      '  workflow_run:',
      '    workflows: [Cleaner]',
      '    types: [completed]',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
      '      - run: npm ci',
      '',
    ].join('\n'))
    assert.equal(report.findings.some(f => f.ruleId === 'supply-workflow-untrusted-checkout'), false)
  })

  it('still flags workflow_run checkout of the workflow_run head followed by a build', () => {
    const report = scanText([
      'name: After CI',
      'on:',
      '  pull_request:',
      '  workflow_run:',
      '    workflows: [CI]',
      '    types: [completed]',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '        with:',
      '          ref: ${{ github.event.workflow_run.head_sha }}',
      '      - run: npm ci',
      '',
    ].join('\n'))
    const hit = report.findings.find(f => f.ruleId === 'supply-workflow-untrusted-checkout')
    assert.ok(hit)
    assert.equal(hit!.severity, 'high')
    assert.match(hit!.evidence.snippet, /workflow_run\.head_sha/)
  })

  it('does not flag pull_request checking out refs/pull because the fork token is read-only', () => {
    const report = scanText([
      'name: PR build',
      'on: pull_request',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '        with:',
      '          ref: refs/pull/${{ github.event.pull_request.number }}/head',
      '      - run: npm ci',
      '',
    ].join('\n'))
    assert.equal(report.findings.some(f => f.ruleId === 'supply-workflow-untrusted-checkout'), false)
  })

  it('does not flag a default checkout on pull_request_target followed by npm ci', () => {
    const report = scanText([
      'name: Build base',
      'on: pull_request_target',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '      - run: npm ci',
      '',
    ].join('\n'))
    assert.equal(report.findings.some(f => f.ruleId === 'supply-workflow-untrusted-checkout'), false)
  })
})

describe('script injection findings', () => {
  it('flags github.event.issue.title interpolated in run:', () => {
    const report = scanText([
      'name: Echo',
      'on: issues',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  echo:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: echo "${{ github.event.issue.title }}"',
      '',
    ].join('\n'))
    const hit = report.findings.find(f => f.ruleId === 'supply-workflow-script-injection')
    assert.ok(hit)
    assert.equal(hit!.severity, 'high')
  })

  it('flags github-script interpolation of a comment body', () => {
    const report = scanText([
      'name: Script',
      'on: issue_comment',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  script:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/github-script@v7',
      '        with:',
      '          script: |',
      '            console.log("${{ github.event.comment.body }}")',
      '',
    ].join('\n'))
    assert.equal(report.findings.some(f => f.ruleId === 'supply-workflow-script-injection'), true)
  })

  it('treats pull_request.number and env-var indirection as safe', () => {
    const number = scanText([
      'name: Number',
      'on: pull_request',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  n:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: echo "${{ github.event.pull_request.number }}"',
      '',
    ].join('\n'))
    assert.equal(number.findings.some(f => f.ruleId === 'supply-workflow-script-injection'), false)

    const env = scanText([
      'name: Env',
      'on: issues',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  n:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - env:',
      '          TITLE: ${{ github.event.issue.title }}',
      '        run: echo "$TITLE"',
      '',
    ].join('\n'))
    assert.equal(env.findings.some(f => f.ruleId === 'supply-workflow-script-injection'), false)
  })
})

describe('permissions findings', () => {
  it('flags missing top-level and job-level permissions as low', () => {
    const report = scanText([
      'name: CI',
      'on: push',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '',
    ].join('\n'))
    const hit = report.findings.find(f => f.ruleId === 'supply-workflow-permissions-missing')
    assert.ok(hit)
    assert.equal(hit!.severity, 'low')
  })

  it('does not flag missing permissions when the job sets them', () => {
    const report = scanText([
      'name: CI',
      'on: push',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    permissions:',
      '      contents: read',
      '    steps:',
      `      - uses: ${SHA}`,
      '',
    ].join('\n'))
    assert.equal(report.findings.some(f => f.ruleId === 'supply-workflow-permissions-missing'), false)
  })

  it('flags write-all on pull_request_target as medium, or high with untrusted checkout', () => {
    const medium = scanText([
      'name: Label',
      'on: pull_request_target',
      'permissions: write-all',
      'jobs:',
      '  label:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: echo label',
      '',
    ].join('\n'))
    const mediumHit = medium.findings.find(f => f.ruleId === 'supply-workflow-permissions-broad')
    assert.ok(mediumHit)
    assert.equal(mediumHit!.severity, 'medium')

    const high = scanText([
      'name: Build',
      'on: issue_comment',
      'permissions:',
      '  contents: write',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '        with:',
      '          ref: refs/pull/${{ github.event.issue.number }}/head',
      '      - run: npm ci',
      '',
    ].join('\n'))
    assert.equal(high.findings.find(f => f.ruleId === 'supply-workflow-permissions-broad')?.severity, 'high')
    assert.equal(high.findings.find(f => f.ruleId === 'supply-workflow-untrusted-checkout')?.severity, 'critical')

    const combined = scanText([
      'name: Build',
      'on: pull_request_target',
      'permissions:',
      '  contents: write',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
      '      - run: npm ci',
      '',
    ].join('\n'))
    assert.equal(combined.findings.find(f => f.ruleId === 'supply-workflow-permissions-broad')?.severity, 'high')
    assert.equal(combined.findings.find(f => f.ruleId === 'supply-workflow-untrusted-checkout')?.severity, 'critical')
  })
})

describe('secrets inherit findings', () => {
  it('flags secrets: inherit on an unpinned reusable workflow as medium', () => {
    const report = scanText([
      'name: Call',
      'on: push',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  call:',
      '    uses: example/repo/.github/workflows/ci.yml@v1',
      '    secrets: inherit',
      '',
    ].join('\n'))
    const hit = report.findings.find(f => f.ruleId === 'supply-workflow-secrets-inherit')
    assert.ok(hit)
    assert.equal(hit!.severity, 'medium')
  })

  it('does not flag secrets: inherit on a SHA-pinned reusable workflow', () => {
    const report = scanText([
      'name: Call',
      'on: push',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  call:',
      '    uses: example/repo/.github/workflows/ci.yml@3d3c42e5aac5ba805825da76410c181273ba90b1',
      '    secrets: inherit',
      '',
    ].join('\n'))
    assert.equal(report.findings.some(f => f.ruleId === 'supply-workflow-secrets-inherit'), false)
  })
})

describe('hardening --base, baseline, and hooks', () => {
  it('reports only newly introduced hardening findings with --base', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-wf-harden-base-'))
    try {
      git(dir, ['init'])
      git(dir, ['config', 'user.email', 'test@example.invalid'])
      git(dir, ['config', 'user.name', 'UltraProbe'])
      git(dir, ['config', 'commit.gpgsign', 'false'])
      writeWorkflow(dir, 'ci.yml', [
        'name: CI',
        'on: issues',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  echo:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - run: echo safe',
        '',
      ].join('\n'))
      git(dir, ['add', '-A'])
      git(dir, ['commit', '-m', 'base'])
      writeWorkflow(dir, 'ci.yml', [
        'name: CI',
        'on: issues',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  echo:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - run: echo "${{ github.event.issue.title }}"',
        '',
      ].join('\n'))
      const diff = scanWorkflows(dir, { base: 'HEAD' })
      assert.equal(diff.findings.filter(f => f.ruleId === 'supply-workflow-script-injection').length, 1)
      assert.equal(diff.findings.some(f => f.ruleId === 'supply-workflow-permissions-missing'), false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('honors --baseline for a hardening finding', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-wf-harden-bl-'))
    try {
      writeWorkflow(dir, 'ci.yml', [
        'name: Echo',
        'on: issues',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  echo:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - run: echo "${{ github.event.issue.title }}"',
        '',
      ].join('\n'))
      const baseline = join(dir, 'baseline.json')
      const written = spawnTs('./run-cli.ts', ['supply', '--workflows', dir, '--update-baseline', '--baseline', baseline, '--lang', 'en'])
      assert.equal(written.code, 0, written.err)
      const gated = spawnTs('./run-cli.ts', ['supply', '--workflows', dir, '--baseline', baseline, '--lang', 'en', '-o', 'json'])
      assert.equal(gated.code, 0, gated.err)
      const parsed = JSON.parse(gated.out) as { findings: Array<{ ruleId: string; baselined?: boolean }> }
      assert.ok(parsed.findings.some(f => f.ruleId === 'supply-workflow-script-injection' && f.baselined === true))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('hooks deny a newly introduced untrusted checkout through the same scanner', async () => {
    const content = [
      'name: Build',
      'on: pull_request_target',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: ${SHA}`,
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
      '      - run: npm ci',
      '',
    ].join('\n')
    const report = scanWorkflowContent('.github/workflows/ci.yml', content)
    assert.equal(report.findings.some(f => f.ruleId === 'supply-workflow-untrusted-checkout' && f.severity === 'high'), true)
    const result = await runAgentHook(JSON.stringify({
      hook_event_name: 'PreToolUse',
      tool_name: 'Write',
      tool_input: {
        file_path: '/tmp/proj/.github/workflows/ci.yml',
        content,
      },
    }), { agent: 'claude-code' })
    const body = JSON.parse(result.stdout)
    assert.equal(body.hookSpecificOutput.permissionDecision, 'deny')
    assert.match(body.hookSpecificOutput.permissionDecisionReason, /supply-workflow-untrusted-checkout/)
  })
})
