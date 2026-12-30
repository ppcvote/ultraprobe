/**
 * ultraprobe guard — PreToolUse latency without ATR.
 * Typical in-process hook decisions must stay under 50 ms.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { runHook } from '../src/guard/hook.js'
import { defaultPolicy } from '../src/guard/policy.js'

describe('guard PreToolUse benchmark', () => {
  it('typical PreToolUse latency without ATR stays under 50 ms', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-guard-bench-'))
    const payload = JSON.stringify({
      hook_event_name: 'PreToolUse',
      tool_name: 'Bash',
      tool_input: { command: 'npm test' },
      cwd: '/tmp/project',
    })
    const options = {
      policy: { ...defaultPolicy('/tmp/ultraprobe-guard-home'), mode: 'enforce' as const, auditLog: join(dir, 'guard.jsonl'), atr: false },
      home: '/tmp/ultraprobe-guard-home',
      atr: false,
      logPath: join(dir, 'guard.jsonl'),
    }
    try {
      await runHook(payload, options)
      const samples: number[] = []
      for (let i = 0; i < 21; i++) {
        const started = performance.now()
        const result = await runHook(payload, options)
        samples.push(performance.now() - started)
        assert.equal(result.stdout, '')
      }
      samples.sort((a, b) => a - b)
      const median = samples[Math.floor(samples.length / 2)]
      assert.ok(median < 50, `median PreToolUse latency ${median.toFixed(2)} ms`)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
