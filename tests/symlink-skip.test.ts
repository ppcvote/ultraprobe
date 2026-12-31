/**
 * Symlink helpers skip only when the host cannot create a symlink.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { symlinkOrSkip } from './fixtures/symlink.js'

describe('symlinkOrSkip', () => {
  it('creates a symlink when the host allows it', t => {
    if (process.env.ULTRAPROBE_TEST_DENY_SYMLINK === '1') {
      t.skip('Symlink creation disabled to simulate a host without symlink privilege')
      return
    }
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-symlink-ok-'))
    try {
      writeFileSync(join(dir, 'target.txt'), 'ok\n')
      assert.equal(symlinkOrSkip(t, join(dir, 'target.txt'), join(dir, 'link.txt')), true)
    } catch (err) {
      if (process.platform === 'win32') {
        t.skip(`Windows denied symlink creation (${(err as NodeJS.ErrnoException).code ?? 'unknown'})`)
        return
      }
      throw err
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('skips with a clear reason when symlink creation is simulated as denied', t => {
    const previous = process.env.ULTRAPROBE_TEST_DENY_SYMLINK
    process.env.ULTRAPROBE_TEST_DENY_SYMLINK = '1'
    const reasons: string[] = []
    const fake = { skip(reason?: string) { reasons.push(reason ?? '') } } as TestContext
    try {
      assert.equal(symlinkOrSkip(fake, 'target', 'link'), false)
      assert.match(reasons[0] ?? '', /without symlink privilege/)
    } finally {
      if (previous === undefined) delete process.env.ULTRAPROBE_TEST_DENY_SYMLINK
      else process.env.ULTRAPROBE_TEST_DENY_SYMLINK = previous
    }
  })
})
