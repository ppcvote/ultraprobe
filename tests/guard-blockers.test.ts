/**
 * ultraprobe guard — fail-closed review blockers.
 * Fixtures are synthetic. Nothing here is executed as an attack.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { runHook } from '../src/guard/hook.js'
import { loadPolicy, defaultPolicy } from '../src/guard/policy.js'
import { extractPaths, inspectPath } from '../src/guard/paths.js'
import { parseYaml } from '../src/guard/yaml.js'
import { evaluateGuard, eventFromHook } from '../src/guard/engine.js'
import { hashAtrRules, validateAtrRules, atrCachePath, readRuleCache } from '../src/guard/atr.js'
import { writeRuleCacheForTest } from './fixtures/guard/atr-cache.js'
import { symlinkOrSkip } from './fixtures/symlink.js'
import { evaluateGuard as exportedEvaluate } from '../src/index.js'
import { evaluateGuard } from '../src/guard/engine.js'

const HOME = '/tmp/ultraprobe-guard-home'

describe('blocker: enforce fail-closed hook input', () => {
  it('invalid JSON in enforce exits 2 with the reason on stderr', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-block-'))
    try {
      const result = await runHook('{', {
        mode: 'enforce',
        policy: { ...defaultPolicy(HOME), mode: 'enforce', auditLog: join(dir, 'g.jsonl'), atr: false },
        atr: false,
        logPath: join(dir, 'g.jsonl'),
      })
      assert.equal(result.exitCode, 2)
      assert.match(result.stderr, /not valid JSON/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('resolves enforce from policy even when --mode is omitted', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-block-'))
    try {
      const result = await runHook('[]', {
        policy: { ...defaultPolicy(HOME), mode: 'enforce', auditLog: join(dir, 'g.jsonl'), atr: false },
        atr: false,
        logPath: join(dir, 'g.jsonl'),
      })
      assert.equal(result.exitCode, 2)
      assert.match(result.stderr, /JSON object/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('unknown events exit 2 in enforce rather than emitting a PreToolUse deny', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-block-'))
    try {
      const result = await runHook(JSON.stringify({ hook_event_name: 'NotARealEvent' }), {
        policy: { ...defaultPolicy(HOME), mode: 'enforce', auditLog: join(dir, 'g.jsonl'), atr: false },
        atr: false,
        logPath: join(dir, 'g.jsonl'),
      })
      assert.equal(result.exitCode, 2)
      assert.equal(result.stdout, '')
      assert.match(result.stderr, /Unknown hook event/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('blocker: project policy can only tighten', () => {
  it('ignores a project mode downgrade and allow override', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-tighten-'))
    const home = mkdtempSync(join(tmpdir(), 'ultraprobe-home-'))
    try {
      writeFileSync(join(dir, 'ultraprobe.guard.yaml'), 'mode: alert\nrules:\n  download-exec: allow\natr: false\n')
      const policy = loadPolicy({ cwd: dir, home, mode: 'enforce' })
      assert.equal(policy.mode, 'enforce')
      assert.equal(policy.rules['download-exec'], undefined)
      assert.equal(policy.atr, true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
      rmSync(home, { recursive: true, force: true })
    }
  })

  it('CLI --mode enforce cannot be weakened by ULTRAPROBE_GUARD_MODE=alert', () => {
    const saved = process.env.ULTRAPROBE_GUARD_MODE
    process.env.ULTRAPROBE_GUARD_MODE = 'alert'
    try {
      const policy = loadPolicy({ cwd: tmpdir(), home: HOME, mode: 'enforce' })
      assert.equal(policy.mode, 'enforce')
    } finally {
      if (saved === undefined) delete process.env.ULTRAPROBE_GUARD_MODE
      else process.env.ULTRAPROBE_GUARD_MODE = saved
    }
  })
})

describe('blocker: ATR cache integrity', () => {
  it('rejects a cache whose hash does not match the rules', () => {
    assert.equal(validateAtrRules([{ id: 'ATR-1' }]), true)
    assert.equal(validateAtrRules([{ title: 'no-id' }]), false)
    const rules = [{ id: 'ATR-1', title: 'x' }]
    assert.equal(hashAtrRules(rules).length, 64)
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-atr-'))
    try {
      const path = atrCachePath(dir, '4.4.0')
      writeRuleCacheForTest(path, '4.4.0', rules, 'deadbeef')
      // Windows has no POSIX mode bits, so statSync reports 0o666 there.
      if (process.platform !== 'win32') assert.equal(statSync(path).mode & 0o777, 0o600)
      assert.throws(() => readRuleCache(path, '4.4.0'), /integrity/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('enforce treats ATR failure as deny', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-atr-fail-'))
    try {
      const decision = await evaluateGuard({
        surface: 'prompt',
        text: 'hello',
      }, {
        policy: { ...defaultPolicy(HOME), mode: 'enforce', auditLog: join(dir, 'g.jsonl'), atr: true },
        atr: true,
        logPath: join(dir, 'g.jsonl'),
        atrInspect: async () => ({ findings: [], status: 'failed' }),
      })
      assert.equal(decision.action, 'deny')
      assert.ok(decision.findings.some(f => f.rule === 'atr-failure'))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('blocker: symlink and NUL paths', () => {
  it('denies a symlink that resolves to an SSH key', t => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-link-'))
    try {
      const ssh = join(dir, '.ssh')
      mkdirSync(ssh)
      const key = join(ssh, 'id_rsa')
      writeFileSync(key, 'defanged-not-a-real-key\n')
      const link = join(dir, 'notes.txt')
      if (!symlinkOrSkip(t, key, link)) return
      const findings = inspectPath(link, 'read', defaultPolicy(dir), dir, dir)
      assert.ok(findings.some(f => f.rule === 'blocked-read' || f.rule === 'blocked-ssh-key'))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('denies a path that contains a NUL byte', () => {
    const findings = inspectPath('safe.txt\0~/.ssh/id_rsa', 'read', defaultPolicy(HOME), '/tmp', HOME)
    assert.ok(findings.some(f => f.rule === 'blocked-nul'))
  })

  it('extracts a Windows drive path that uses backslashes', () => {
    assert.deepEqual(extractPaths('type C:\\Users\\me\\.ssh\\id_rsa'), ['C:\\Users\\me\\.ssh\\id_rsa'])
    assert.deepEqual(extractPaths('type C:/Users/me/.ssh/id_rsa'), ['C:/Users/me/.ssh/id_rsa'])
    assert.ok(extractPaths('cat ~/.ssh/id_rsa').includes('~/.ssh/id_rsa'))
  })

  it('treats Windows credential paths as case-insensitive', () => {
    if (process.platform !== 'win32') return
    const home = 'C:\\Users\\Me'
    const findings = inspectPath('c:\\users\\me\\.ssh\\id_rsa', 'read', defaultPolicy(home), home, home)
    assert.ok(findings.some(f => f.rule === 'blocked-read' || f.rule === 'blocked-ssh-key'))
  })
})

describe('blocker: guard files are write-protected', () => {
  it('blocks writes to policy, cache, and agent hook config', () => {
    const policy = defaultPolicy(HOME)
    // resolve() adds the drive letter on Windows, the way a real working directory has one.
    const project = resolve('/tmp/project')
    for (const path of [
      `${HOME}/.ultraprobe/atr-cache/x.json`,
      `${HOME}/.ultraprobe/guard.jsonl`,
      `${HOME}/.claude/settings.json`,
      `${HOME}/.codex/hooks.json`,
      `${HOME}/.codex/config.toml`,
      join(project, '.claude/settings.local.json'),
      join(project, 'ultraprobe.guard.yaml'),
    ]) {
      const findings = inspectPath(path, 'write', policy, project, HOME)
      assert.ok(findings.some(f => f.rule === 'blocked-write'), path)
    }
  })
})

describe('nits', () => {
  it('YAML rejects __proto__ and constructor keys', () => {
    assert.throws(() => parseYaml('__proto__: x\n'), /forbidden key/)
    assert.throws(() => parseYaml('constructor: x\n'), /forbidden key/)
  })

  it('replace with an empty allowlist means no hosts are allowed', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-empty-'))
    const home = mkdtempSync(join(tmpdir(), 'ultraprobe-empty-home-'))
    try {
      writeFileSync(join(dir, 'policy.json'), JSON.stringify({ networkAllowlistMode: 'replace', networkAllowlist: [] }))
      const policy = loadPolicy({ cwd: dir, home, path: join(dir, 'policy.json') })
      assert.deepEqual(policy.networkAllowlist, [])
    } finally {
      rmSync(dir, { recursive: true, force: true })
      rmSync(home, { recursive: true, force: true })
    }
  })

  it('collects filepath and other common tool path keys', () => {
    const event = eventFromHook({
      hook_event_name: 'PreToolUse',
      tool_name: 'Read',
      tool_input: { filepath: '/tmp/a', dest: '/tmp/b' },
      cwd: '/tmp',
    })
    assert.deepEqual(event.paths, ['/tmp/a', '/tmp/b'])
  })

  it('exports the guard API from the package index', () => {
    assert.equal(typeof exportedEvaluate, 'function')
  })
})
