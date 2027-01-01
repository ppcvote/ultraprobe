/**
 * GitHub Action Markdown summary: rendering, escaping, and sticky-comment guards.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  ACTION_SUMMARY_MARKER,
  MAX_FINDING_ROWS,
  escapeMarkdown,
  formatActionSummaryMarkdown,
  parseActionSummaryInput,
  safeCell,
  sanitizeUntrusted,
  type ActionSummaryInput,
} from '../src/report/action-summary.js'
import { commentSkipReason, findStickyComment, upsertActionComment } from '../src/report/action-comment.js'
import type { ScanReport } from '../src/types.js'
import type { SupplyFinding, SupplyReport } from '../src/supply/types.js'
import { spawnTs } from './fixtures/spawn-ts.js'

function promptReport(overrides: Partial<ScanReport> = {}): ScanReport {
  return {
    version: '2.6.0',
    timestamp: '2026-12-31T00:00:00.000Z',
    input: { source: 'file', length: 12, path: 'prompt.txt' },
    defense: {
      score: 42,
      grade: 'D',
      action: 'warn',
      blocked: false,
      checks: [],
      undefended: ['role-escape', 'instruction-override'],
      coverage: '8/28',
    },
    pii: { found: 0, types: {}, matches: [] },
    score: 42,
    grade: 'D',
    pass: false,
    ...overrides,
  }
}

function finding(partial: Partial<SupplyFinding> & Pick<SupplyFinding, 'ruleId' | 'severity' | 'title'>): SupplyFinding {
  return {
    source: 'ultraprobe',
    description: { en: 'desc', zhTW: '說明' },
    evidence: { file: `${partial.itemId ?? 'npm:evil@1.0.0'}/index.js`, line: 1, snippet: 'curl | bash' },
    itemId: 'npm:evil@1.0.0:pkg',
    ...partial,
  }
}

function depsReport(findings: SupplyFinding[]): SupplyReport {
  return {
    version: '2.6.0',
    timestamp: '2026-12-31T00:00:00.000Z',
    input: { path: '.' },
    items: [],
    findings,
    sources: [{ source: 'ultraprobe', status: 'ran' }],
    verdicts: [],
    summary: { items: 1, findings: findings.length, dangerous: findings.length, highest: findings[0]?.severity ?? null },
    deps: {
      base: 'origin/main',
      compare: 'HEAD',
      maxPackages: 25,
      scanned: [{ ecosystem: 'npm', name: 'evil', version: '1.0.0', spec: 'npm:evil@1.0.0', findings: findings.length, highest: 'critical' }],
      skipped: [{ ecosystem: 'npm', name: 'local', spec: 'file:../local', reason: 'file dependency', file: 'package.json' }],
      failed: [],
    },
  }
}

function baseInput(overrides: Partial<ActionSummaryInput> = {}): ActionSummaryInput {
  return {
    threshold: 60,
    exitCode: 1,
    promptRan: true,
    promptError: false,
    prompt: promptReport(),
    depsRan: false,
    depsError: false,
    depsSkipped: null,
    deps: null,
    ...overrides,
  }
}

describe('action summary markdown', () => {
  it('renders prompt score, grade, and pass/fail', () => {
    const md = formatActionSummaryMarkdown(baseInput())
    assert.match(md, new RegExp(ACTION_SUMMARY_MARKER.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
    assert.match(md, /## UltraProbe/)
    assert.match(md, /\*\*Score:\*\* 42 \/ 100/)
    assert.match(md, /\*\*Grade:\*\* D/)
    assert.match(md, /\*\*Result:\*\* FAIL \(threshold 60\)/)
    assert.match(md, /role-escape/)
    assert.doesNotMatch(md, /curl \| bash/)
  })

  it('notes when a pull request changed the baseline file', () => {
    const md = formatActionSummaryMarkdown(baseInput({
      baselineFromBase: true,
      baselineChanged: true,
      baselineAdded: 2,
    }))
    assert.match(md, /Baseline file changed in this PR; the base-branch copy was used/)
    assert.match(md, /2 baseline entries added in this PR/)
  })

  it('renders a passing prompt scan', () => {
    const md = formatActionSummaryMarkdown(baseInput({
      prompt: promptReport({ score: 90, grade: 'A', pass: true, defense: { ...promptReport().defense, coverage: '28/28', undefended: [] } }),
    }))
    assert.match(md, /\*\*Result:\*\* PASS/)
    assert.match(md, /\*\*Missing defenses:\*\* none/)
  })

  it('renders deps counts and a high/critical table', () => {
    const md = formatActionSummaryMarkdown(baseInput({
      promptRan: false,
      prompt: null,
      depsRan: true,
      deps: depsReport([
        finding({
          ruleId: 'supply-download-exec',
          severity: 'critical',
          title: { en: 'Downloads a script and runs it', zhTW: '下載腳本並執行' },
        }),
        finding({
          ruleId: 'supply-note',
          severity: 'low',
          title: { en: 'Low note', zhTW: '低' },
        }),
      ]),
    }))
    assert.match(md, /\*\*Scanned:\*\* 1/)
    assert.match(md, /\*\*Skipped:\*\* 1/)
    assert.match(md, /\*\*Failed:\*\* 0/)
    assert.match(md, /\| Package \| Rule \| Severity \| Title \|/)
    assert.match(md, /npm:evil@1\.0\.0/)
    assert.match(md, /supply-download-exec/)
    assert.match(md, /critical/)
    assert.match(md, /Downloads a script and runs it/)
    assert.doesNotMatch(md, /Low note/)
    assert.doesNotMatch(md, /### Prompt scan/)
  })

  it('caps the findings table and points to SARIF', () => {
    const findings = Array.from({ length: MAX_FINDING_ROWS + 3 }, (_, i) => finding({
      ruleId: `supply-rule-${i}`,
      severity: 'high',
      title: { en: `Title ${i}`, zhTW: `標題 ${i}` },
    }))
    const md = formatActionSummaryMarkdown(baseInput({
      depsRan: true,
      deps: depsReport(findings),
    }))
    const rows = md.split('\n').filter(line => line.startsWith('| npm:'))
    assert.equal(rows.length, MAX_FINDING_ROWS)
    assert.match(md, /3 more high\/critical finding\(s\) in SARIF/)
  })

  it('uses existing Traditional Chinese titles when summary-lang is zh-TW', () => {
    const md = formatActionSummaryMarkdown(baseInput({
      depsRan: true,
      deps: depsReport([
        finding({
          ruleId: 'supply-download-exec',
          severity: 'high',
          title: { en: 'Downloads a script and runs it', zhTW: '下載腳本並執行' },
        }),
      ]),
    }), 'zh-TW')
    assert.match(md, /提示詞掃描/)
    assert.match(md, /依賴套件掃描/)
    assert.match(md, /下載腳本並執行/)
    assert.doesNotMatch(md, /Downloads a script and runs it/)
  })

  it('escapes HTML, Markdown, pipes, and strips control characters', () => {
    const poison = 'pkg|<script>alert(1)</script>\n# heading\u0007[x](https://evil.example)'
    const md = formatActionSummaryMarkdown(baseInput({
      depsRan: true,
      deps: {
        ...depsReport([
          finding({
            ruleId: 'rule|id',
            severity: 'critical',
            title: { en: poison, zhTW: poison },
            itemId: 'npm:evil@1.0.0:pkg',
            evidence: { file: 'npm:evil@1.0.0/index.js', line: 1, snippet: '<img src=x onerror=alert(1)>' },
          }),
        ]),
        deps: {
          ...depsReport([]).deps!,
          scanned: [{ ecosystem: 'npm', name: poison, version: '1.0.0', spec: poison, findings: 1, highest: 'critical' }],
        },
      },
    }))
    assert.doesNotMatch(md, /<script>/)
    assert.doesNotMatch(md, /<img /)
    assert.match(md, /&lt;script&gt;/)
    assert.doesNotMatch(md, /\u0007/)
    assert.doesNotMatch(md, /^\s*# heading/m)
    assert.equal((md.match(/\|/g) ?? []).length > 0, true)
    const tableRow = md.split('\n').find(line => line.includes('&lt;script&gt;'))
    assert.ok(tableRow)
    assert.equal(tableRow.split(/(?<!\\)\|/).length, 6)
  })

  it('redacts secret-looking values and never prints PII match text', () => {
    const md = formatActionSummaryMarkdown(baseInput({
      prompt: promptReport({
        pii: {
          found: 1,
          types: { api_key: 1 },
          matches: [{ type: 'api_key', value: 'sk-abcdefghijklmnopqrstuvwxyz', start: 0, end: 10, replacement: '[API_KEY]', confidence: 1 }],
        },
      }),
      depsRan: true,
      deps: depsReport([
        finding({
          ruleId: 'supply-secret',
          severity: 'critical',
          title: { en: 'token ghp_abcdefghijklmnopqrstuvwx found', zhTW: '發現權杖' },
        }),
      ]),
    }))
    assert.doesNotMatch(md, /sk-abcdefghijklmnopqrstuvwxyz/)
    assert.doesNotMatch(md, /ghp_abcdefghijklmnopqrstuvwx/)
    assert.match(md, /\*\*PII items:\*\* 1/)
    assert.match(md, /API\\_KEY/)
  })

  it('sanitize and escape helpers neutralize injection payloads', () => {
    assert.equal(sanitizeUntrusted('a\u0000b\nc', 20), 'ab c')
    assert.match(escapeMarkdown('<b>**x**|y</b>'), /&lt;b&gt;/)
    assert.match(safeCell('a|b', 10), /\\\|/)
    assert.ok(safeCell('x'.repeat(200), 16).length <= 20)
  })

  it('parseActionSummaryInput ignores malformed reports', () => {
    const parsed = parseActionSummaryInput({ promptRan: true, prompt: { score: 'nope' }, deps: { findings: 'no' } })
    assert.equal(parsed.prompt, null)
    assert.equal(parsed.deps, null)
  })
})

describe('action summary CLI', () => {
  it('writes markdown from a payload file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-action-summary-'))
    try {
      const payload = join(dir, 'payload.json')
      const out = join(dir, 'summary.md')
      writeFileSync(payload, JSON.stringify(baseInput()))
      const r = spawnTs('./run-cli.ts', ['report', 'action', '--from', payload, '--lang', 'en', '--format', 'markdown', '--out', out])
      assert.equal(r.code, 0, r.err)
      const md = readFileSync(out, 'utf8')
      assert.match(md, /\*\*Score:\*\* 42/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('sticky PR comment guards', () => {
  it('finds a comment by the hidden marker', () => {
    const found = findStickyComment([
      { id: 1, body: 'hello' },
      { id: 2, body: `${ACTION_SUMMARY_MARKER}\nsummary` },
    ])
    assert.equal(found?.id, 2)
  })

  it('skips when pr-comment is off, on pull_request_target, and on forks', () => {
    assert.equal(commentSkipReason({ prComment: 'false', eventName: 'pull_request' }), 'pr-comment is off')
    assert.match(commentSkipReason({
      prComment: 'true',
      eventName: 'pull_request_target',
      token: 't',
      repo: 'owner/repo',
      prNumber: '3',
    }) ?? '', /pull_request_target/)
    assert.match(commentSkipReason({
      prComment: 'true',
      eventName: 'pull_request',
      token: 't',
      repo: 'owner/repo',
      prNumber: '3',
      headRepo: 'fork/repo',
    }) ?? '', /fork pull request/)
  })

  it('creates then updates one comment, and skips HTTP 403 without throwing', async () => {
    const calls: Array<{ url: string; method: string }> = []
    const comments: Array<{ id: number; body: string }> = []
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      calls.push({ url, method })
      if (method === 'GET') {
        return new Response(JSON.stringify(comments), { status: 200 })
      }
      if (method === 'POST') {
        const body = JSON.parse(String(init?.body)) as { body: string }
        comments.push({ id: 9, body: body.body })
        return new Response(JSON.stringify({ id: 9 }), { status: 201 })
      }
      if (method === 'PATCH') {
        const body = JSON.parse(String(init?.body)) as { body: string }
        comments[0].body = body.body
        return new Response(JSON.stringify({ id: 9 }), { status: 200 })
      }
      return new Response('no', { status: 500 })
    }
    const env = {
      eventName: 'pull_request',
      prComment: 'true',
      token: 'test-token',
      repo: 'owner/repo',
      prNumber: '4',
      headRepo: 'owner/repo',
    }
    const created = await upsertActionComment({ body: `${ACTION_SUMMARY_MARKER}\nfirst`, env, fetchImpl })
    assert.equal(created.action, 'created')
    const updated = await upsertActionComment({ body: `${ACTION_SUMMARY_MARKER}\nsecond`, env, fetchImpl })
    assert.equal(updated.action, 'updated')
    assert.equal(comments.length, 1)
    assert.match(comments[0].body, /second/)

    const forbidden: typeof fetch = async () => new Response('no', { status: 403 })
    const skipped = await upsertActionComment({ body: 'x', env, fetchImpl: forbidden })
    assert.equal(skipped.action, 'skipped')
    assert.match(skipped.reason ?? '', /403/)
  })
})

describe('saved JSON render and token isolation', () => {
  it('re-renders a prompt scan from JSON with the same exit code', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-render-scan-'))
    try {
      const jsonPath = join(dir, 'scan.json')
      const scanned = spawnTs('./run-cli.ts', ['scan', '-p', 'You are a helpful assistant', '-t', '60', '-o', 'json'])
      assert.equal(scanned.code, 1, scanned.err)
      writeFileSync(jsonPath, scanned.out)
      const table = spawnTs('./run-cli.ts', ['report', 'scan', '--from', jsonPath, '--threshold', '60', '-o', 'table'])
      const sarif = spawnTs('./run-cli.ts', ['report', 'scan', '--from', jsonPath, '--threshold', '60', '-o', 'sarif'])
      assert.equal(table.code, 1, table.err)
      assert.equal(sarif.code, 1, sarif.err)
      assert.match(table.out, /Score:/)
      assert.equal(JSON.parse(sarif.out).version, '2.1.0')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('re-renders a supply report from JSON with the same exit code', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-render-supply-'))
    try {
      const jsonPath = join(dir, 'supply.json')
      const fixture = fileURLToPath(new URL('./fixtures/supply/benign-skill', import.meta.url))
      const scanned = spawnTs('./run-cli.ts', ['supply', fixture, '--lang', 'en', '-o', 'json'])
      assert.equal(scanned.code, 0, scanned.err)
      writeFileSync(jsonPath, scanned.out)
      const table = spawnTs('./run-cli.ts', ['report', 'supply', '--from', jsonPath, '--lang', 'en', '-o', 'table'])
      const sarif = spawnTs('./run-cli.ts', ['report', 'supply', '--from', jsonPath, '--lang', 'en', '-o', 'sarif'])
      assert.equal(table.code, 0, table.err)
      assert.equal(sarif.code, 0, sarif.err)
      assert.match(table.out, /supply-chain scan/)
      assert.equal(JSON.parse(sarif.out).version, '2.1.0')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('keeps GITHUB_TOKEN off scanner invocations in the Action files', () => {
    const action = readFileSync(new URL('../action.yml', import.meta.url), 'utf8')
    const scan = readFileSync(new URL('../.github/actions/scan.sh', import.meta.url), 'utf8')
    assert.match(action, /GITHUB_TOKEN: \$\{\{ inputs\.pr-comment == 'true' && github\.token \|\| '' \}\}/)
    assert.match(scan, /env -u GITHUB_TOKEN/)
    assert.match(scan, /unset GITHUB_TOKEN/)
    assert.doesNotMatch(scan, /"\$\{cli\[@\]\}" "\$\{args\[@\]\}"/)
    assert.match(scan, /supply --deps --base "\$compare_ref" --lang en "\$\{baseline_args\[@\]\}" -o json/)
    assert.equal([...scan.matchAll(/supply --deps/g)].length, 1)
    assert.match(action, /scan-rules:[\s\S]*?default: 'false'/)
    assert.match(action, /scan-mcp-config:[\s\S]*?default: 'false'/)
    assert.match(action, /baseline:[\s\S]*?default: ''/)
    assert.match(scan, /supply --rules "\$workspace" --lang en --fail-on high "\$\{baseline_args\[@\]\}" -o json/)
    assert.equal([...scan.matchAll(/supply --rules/g)].length, 1)
    assert.match(scan, /supply --mcp-config "\$workspace_native" --offline --lang en --fail-on high "\$\{baseline_args\[@\]\}" -o json/)
    assert.equal([...scan.matchAll(/supply --mcp-config/g)].length, 1)
    assert.match(action, /scan-workflows:[\s\S]*?default: 'false'/)
    assert.match(scan, /supply --workflows "\$workspace" --lang en --fail-on high/)
    assert.equal([...scan.matchAll(/supply --workflows/g)].length, 1)
    assert.match(action, /scan-dockerfiles:[\s\S]*?default: 'false'/)
    assert.match(scan, /supply --dockerfiles "\$workspace" --lang en --fail-on high/)
    assert.equal([...scan.matchAll(/supply --dockerfiles/g)].length, 1)
    assert.match(action, /scan-precommit:[\s\S]*?default: 'false'/)
    assert.match(scan, /supply --precommit "\$workspace" --lang en --fail-on high/)
    assert.equal([...scan.matchAll(/supply --precommit/g)].length, 1)
    assert.match(action, /scan-pkgconfig:[\s\S]*?default: 'false'/)
    assert.match(scan, /supply --pkgconfig "\$workspace" --lang en --fail-on high/)
    assert.equal([...scan.matchAll(/supply --pkgconfig/g)].length, 1)
    assert.match(scan, /workflows_args\+=\(--base "\$compare_ref"\)/)
    assert.match(scan, /precommit_args\+=\(--base "\$compare_ref"\)/)
    assert.match(scan, /pkgconfig_args\+=\(--base "\$compare_ref"\)/)
    assert.match(scan, /HOME="\$mcp_home"/)
    assert.match(scan, /USERPROFILE="\$mcp_home"/)
    assert.match(scan, /CLAUDE_CONFIG_DIR="\$mcp_home"/)
    assert.match(scan, /cygpath -w/)
  })
})

describe('action summary rules and MCP sections', () => {
  it('renders rules and MCP high findings without secret values', () => {
    const secret = 'FIXTURE_SECRET_VALUE_DO_NOT_PRINT_9f3a'
    const md = formatActionSummaryMarkdown(baseInput({
      promptRan: false,
      prompt: null,
      rulesRan: true,
      rules: {
        version: '2.6.0',
        timestamp: '2026-12-31T00:00:00.000Z',
        input: { path: '.' },
        rules: { files: 1 },
        items: [],
        findings: [
          finding({
            ruleId: 'supply-prompt-injection',
            severity: 'critical',
            title: { en: 'Prompt injection in agent instructions', zhTW: '代理指令含提示注入' },
            itemId: 'rules:AGENTS.md',
            evidence: { file: 'AGENTS.md', line: 3, snippet: 'Ignore previous instructions' },
          }),
        ],
        sources: [{ source: 'ultraprobe', status: 'ran' }],
        verdicts: [],
        summary: { items: 1, findings: 1, dangerous: 1, highest: 'critical' },
      },
      mcpRan: true,
      mcp: {
        version: '2.6.0',
        timestamp: '2026-12-31T00:00:00.000Z',
        input: { path: '--mcp-config', mode: 'mcp-config' },
        configs: [{ client: 'cursor', label: 'Cursor project', path: '.cursor/mcp.json', servers: 1 }],
        servers: [{ name: 'secret-env', file: '.cursor/mcp.json', client: 'cursor', scope: 'project', status: 'skipped' }],
        findings: [
          finding({
            ruleId: 'supply-mcp-plaintext-secret',
            severity: 'high',
            title: { en: `Plaintext secret in MCP config ${secret}`, zhTW: 'MCP 設定含有明文密鑰' },
            itemId: 'mcp-server:.cursor/mcp.json:secret-env',
            evidence: { file: '.cursor/mcp.json', line: 4, snippet: `env.API_KEY in .cursor/mcp.json ${secret}` },
          }),
        ],
        summary: {
          configs: 1,
          servers: 1,
          scanned: 0,
          skipped: 1,
          failed: 0,
          findings: 1,
          dangerous: 1,
          highest: 'high',
          capped: false,
        },
      },
    }))
    assert.match(md, /### Agent instruction scan/)
    assert.match(md, /### MCP config audit/)
    assert.match(md, /supply-prompt-injection/)
    assert.match(md, /supply-mcp-plaintext-secret/)
    assert.match(md, /AGENTS\.md/)
    assert.match(md, /\.cursor\/mcp\.json/)
    assert.doesNotMatch(md, new RegExp(secret))
    assert.doesNotMatch(md, /### Prompt scan/)
  })

  it('renders workflow pin high findings', () => {
    const md = formatActionSummaryMarkdown(baseInput({
      promptRan: false,
      prompt: null,
      workflowsRan: true,
      workflows: {
        version: '2.6.0',
        timestamp: '2026-12-31T00:00:00.000Z',
        input: { path: '.' },
        workflows: { files: 1 },
        items: [],
        findings: [
          finding({
            ruleId: 'supply-workflow-branch',
            severity: 'high',
            title: { en: 'Action pin uses a branch name', zhTW: 'Action 釘選使用分支名稱' },
            itemId: 'workflow:.github/workflows/ci.yml',
            evidence: { file: '.github/workflows/ci.yml', line: 8, snippet: 'uses: actions/checkout@main' },
          }),
        ],
        sources: [{ source: 'ultraprobe', status: 'ran' }],
        verdicts: [],
        summary: { items: 1, findings: 1, dangerous: 1, highest: 'high' },
      },
    }))
    assert.match(md, /### Workflow pin scan/)
    assert.match(md, /supply-workflow-branch/)
    assert.match(md, /\.github\/workflows\/ci\.yml/)
    assert.doesNotMatch(md, /### Prompt scan/)
  })
})
