/**
 * Claude Code settings merge, dry run, idempotency, and uninstall.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { applyInstall, applyUninstall, planInstall } from '../src/hooks/install.js'
import { formatPrint } from '../src/hooks/snippet.js'

describe('hooks print', () => {
  it('prints official Claude Code, Codex, and Cursor keys', () => {
    const claude = formatPrint('claude-code')
    assert.match(claude, /"PreToolUse"/)
    assert.match(claude, /"Bash\|PowerShell"/)
    assert.match(claude, /AGENTS\.md/)
    assert.match(claude, /Write\|Edit\|MultiEdit/)
    assert.match(claude, /ultraprobe hooks run --agent claude-code/)
    const codex = formatPrint('codex')
    assert.match(codex, /"commandWindows"/)
    assert.match(codex, /codex mcp add ultraprobe/)
    const cursor = formatPrint('cursor')
    assert.match(cursor, /"beforeShellExecution"/)
    assert.match(cursor, /"preToolUse"/)
    assert.match(cursor, /"version": 1/)
  })
})

describe('hooks install', () => {
  it('dry-run does not write and shows a diff', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-hooks-'))
    try {
      const plan = planInstall({ cwd: dir, project: true })
      assert.equal(plan.dryRun, true)
      assert.equal(plan.wrote, false)
      assert.equal(existsSync(join(dir, '.claude', 'settings.json')), false)
      assert.match(plan.diff, /\+/)
      const dry = applyInstall({ cwd: dir, project: true })
      assert.equal(dry.wrote, false)
      assert.equal(existsSync(join(dir, '.claude', 'settings.json')), false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('merges without deleting existing hooks and is idempotent', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-hooks-'))
    try {
      mkdirSync(join(dir, '.claude'), { recursive: true })
      const path = join(dir, '.claude', 'settings.json')
      writeFileSync(path, JSON.stringify({
        permissions: { allow: ['Bash'] },
        hooks: {
          PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'echo keep-me' }] }],
        },
      }, null, 2))
      const first = applyInstall({ cwd: dir, project: true, yes: true })
      assert.equal(first.wrote, true)
      assert.equal(existsSync(`${path}.ultraprobe-bak`), true)
      const settings = JSON.parse(readFileSync(path, 'utf8'))
      assert.deepEqual(settings.permissions, { allow: ['Bash'] })
      assert.equal(settings.hooks.PreToolUse[0].hooks[0].command, 'echo keep-me')
      assert.ok(settings.hooks.PreToolUse.some((group: { hooks: { command: string }[] }) =>
        group.hooks.some(h => h.command === 'ultraprobe hooks run --agent claude-code')))
      const second = applyInstall({ cwd: dir, project: true, yes: true })
      assert.equal(second.changed, false)
      const again = JSON.parse(readFileSync(path, 'utf8'))
      const ours = again.hooks.PreToolUse.filter((group: { hooks: { command: string }[] }) =>
        group.hooks.some(h => h.command === 'ultraprobe hooks run --agent claude-code'))
      assert.equal(ours.length, 2)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('uninstall removes only UltraProbe hooks', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-hooks-'))
    try {
      mkdirSync(join(dir, '.claude'), { recursive: true })
      const path = join(dir, '.claude', 'settings.json')
      writeFileSync(path, JSON.stringify({
        hooks: {
          PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'echo keep-me' }] }],
        },
      }, null, 2))
      applyInstall({ cwd: dir, project: true, yes: true })
      const removed = applyUninstall({ cwd: dir, project: true, yes: true })
      assert.equal(removed.wrote, true)
      const settings = JSON.parse(readFileSync(path, 'utf8'))
      assert.equal(settings.hooks.PreToolUse.length, 1)
      assert.equal(settings.hooks.PreToolUse[0].hooks[0].command, 'echo keep-me')
      assert.equal(settings.hooks.FileChanged, undefined)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('upgrades an older UltraProbe FileChanged matcher and stays idempotent', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-hooks-upgrade-'))
    try {
      mkdirSync(join(dir, '.claude'), { recursive: true })
      const path = join(dir, '.claude', 'settings.json')
      writeFileSync(path, JSON.stringify({
        hooks: {
          FileChanged: [{
            matcher: 'SKILL.md|.mcp.json|mcp.json',
            hooks: [{ type: 'command', command: 'ultraprobe hooks run --agent claude-code', timeout: 30 }],
          }],
        },
      }, null, 2))
      const first = applyInstall({ cwd: dir, project: true, yes: true })
      assert.equal(first.wrote, true)
      const settings = JSON.parse(readFileSync(path, 'utf8'))
      const matchers = settings.hooks.FileChanged.map((group: { matcher: string }) => group.matcher)
      assert.equal(matchers.filter((matcher: string) => matcher.includes('SKILL.md')).length, 1)
      assert.match(matchers.join('\n'), /AGENTS\.md/)
      const second = applyInstall({ cwd: dir, project: true, yes: true })
      assert.equal(second.changed, false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('upgrades an older UltraProbe Write|Edit matcher and stays idempotent', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-hooks-upgrade-write-'))
    try {
      mkdirSync(join(dir, '.claude'), { recursive: true })
      const path = join(dir, '.claude', 'settings.json')
      writeFileSync(path, JSON.stringify({
        hooks: {
          PreToolUse: [{
            matcher: 'Write|Edit',
            hooks: [{ type: 'command', command: 'ultraprobe hooks run --agent claude-code', timeout: 30 }],
          }],
        },
      }, null, 2))
      const first = applyInstall({ cwd: dir, project: true, yes: true })
      assert.equal(first.wrote, true)
      const settings = JSON.parse(readFileSync(path, 'utf8'))
      const matchers = settings.hooks.PreToolUse.map((group: { matcher: string }) => group.matcher)
      assert.equal(matchers.filter((matcher: string) => matcher.includes('Write')).length, 1)
      assert.match(matchers.join('\n'), /MultiEdit/)
      const second = applyInstall({ cwd: dir, project: true, yes: true })
      assert.equal(second.changed, false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
