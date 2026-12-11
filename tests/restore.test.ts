/**
 * ultraprobe — restore() with values that look like replacement patterns
 * "$&", "$$", "$1", "$'" mean something to String.replace(). An e-mail address
 * may contain them, and "$&" used to make restore() loop forever. A synchronous
 * loop cannot be interrupted from inside, so each case runs in its own process
 * and is killed if it does not finish.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { restore } from '../src/core/pii.js'
import { spawnTs } from './fixtures/spawn-ts.js'

describe('restore() — values are inserted literally', () => {
  for (const email of ['a$&b@example.com', 'a$$b@example.com', 'a$1b@example.com', `a$'b@example.com`, 'a$`b@example.com']) {
    it(`${email} → finishes, and comes back unchanged each time it is mentioned`, () => {
      const r = spawnTs('./run-restore.ts', [`mail ${email}`, 'To [EMAIL_1], cc [EMAIL_1].'], 15_000)
      assert.equal(r.timedOut, false, 'restore() did not finish within 15 seconds')
      assert.deepEqual(JSON.parse(r.out), { cleaned: 'mail [EMAIL_1]', restored: `To ${email}, cc ${email}.` })
    })
  }

  it('a restored value is not searched for further placeholders', () => {
    const vault = { id: 'v', entries: new Map([['[A_1]', 'see [B_1]'], ['[B_1]', 'secret']]) }
    assert.equal(restore('[A_1] / [B_1]', vault), 'see [B_1] / secret')
  })

  it('a placeholder that is the start of another one (mask mode) does not shadow it', () => {
    const vault = { id: 'v', entries: new Map([['J***', 'Jane'], ['J*******', 'Jonathan']]) }
    assert.equal(restore('J******* and J***', vault), 'Jonathan and Jane')
  })
})
