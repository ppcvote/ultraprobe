/**
 * ultraprobe guard — install prints config and writes only with --write.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { formatInstall, writeInstall } from '../src/guard/install.js'
import { formatAuditSummary } from '../src/guard/audit.js'

describe('guard install', () => {
  it('prints Claude Code and Codex snippets', () => {
    const text = formatInstall({ agent: 'auto', mode: 'alert' })
    assert.match(text, /Claude Code/)
    assert.match(text, /Codex CLI/)
    assert.match(text, /PreToolUse/)
    assert.match(text, /UserPromptSubmit/)
    assert.match(text, /does not edit files|Pass --write/)
  })

  it('writes project hook files only when asked', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-install-'))
    try {
      assert.equal(existsSync(join(dir, '.claude', 'settings.json')), false)
      const written = writeInstall({ agent: 'claude', mode: 'enforce', project: true, cwd: dir, home: dir })
      assert.equal(written.length, 1)
      const settings = JSON.parse(readFileSync(join(dir, '.claude', 'settings.json'), 'utf8'))
      assert.equal(settings.hooks.PreToolUse[0].hooks[0].command.includes('--mode enforce'), true)
      assert.equal(settings.hooks.PreToolUse[0].hooks[0].timeout, 30)
      assert.equal(settings.hooks.PreToolUse[0].hooks[0].onFailure, 'block')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('guard log summary', () => {
  it('prints English and zh-TW labels', () => {
    const text = formatAuditSummary([
      { ts: '2026-12-30T00:00:00.000Z', action: 'warn', mode: 'alert', surface: 'shell', rules: ['download-exec'], reason: 'x', elapsedMs: 1, atr: 'absent' },
    ])
    assert.match(text, /UltraProbe guard audit/)
    assert.match(text, /防護稽核摘要/)
    assert.match(text, /warn 1/)
    assert.match(text, /ask 0/)
  })
})
