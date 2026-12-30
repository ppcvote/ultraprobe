#!/usr/bin/env node
/**
 * Measure typical PreToolUse latency without ATR.
 * In-process hook evaluation is the 50 ms gate. CLI spawn time is printed too,
 * because a real hook process also pays Node startup.
 * Run after `npm run build`.
 */
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const cli = join(root, 'bin/ultraprobe.mjs')
const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-guard-bench-'))
const input = JSON.stringify({
  hook_event_name: 'PreToolUse',
  tool_name: 'Bash',
  tool_input: { command: 'npm test' },
  cwd: dir,
})

function spawnOnce() {
  const started = process.hrtime.bigint()
  const result = spawnSync(process.execPath, [cli, 'guard', 'hook', '--mode', 'enforce', '--no-atr', '--log', join(dir, 'log.jsonl')], {
    encoding: 'utf8',
    input,
  })
  const ms = Number(process.hrtime.bigint() - started) / 1e6
  if (result.status !== 0) throw new Error(result.stderr || `hook exited ${result.status}`)
  return ms
}

try {
  const { runHook } = await import(pathToFileURL(join(root, 'dist/guard/hook.js')).href)
  const options = { mode: 'enforce', atr: false, logPath: join(dir, 'inproc.jsonl'), home: dir, cwd: dir }
  await runHook(input, options)
  const inproc = []
  for (let i = 0; i < 21; i++) {
    const started = process.hrtime.bigint()
    await runHook(input, options)
    inproc.push(Number(process.hrtime.bigint() - started) / 1e6)
  }
  inproc.sort((a, b) => a - b)
  const inprocMedian = inproc[Math.floor(inproc.length / 2)]

  spawnOnce()
  const spawned = Array.from({ length: 21 }, spawnOnce).sort((a, b) => a - b)
  const spawnMedian = spawned[Math.floor(spawned.length / 2)]

  process.stdout.write(`PreToolUse in-process median without ATR: ${inprocMedian.toFixed(2)} ms\n`)
  process.stdout.write(`PreToolUse CLI spawn median without ATR: ${spawnMedian.toFixed(2)} ms\n`)
  if (inprocMedian >= 50) process.exitCode = 1
} finally {
  rmSync(dir, { recursive: true, force: true })
}
