import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

// Reuse the tsx loader flags this test process was started with.
const LOADER = process.execArgv.filter(a => !a.startsWith('--test'))

/** Run a script from this directory in its own process; it is killed after `timeout` ms. */
export function spawnTs(script: string, args: string[], timeout = 30_000) {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  const file = fileURLToPath(new URL(script, import.meta.url))
  const r = spawnSync(process.execPath, [...LOADER, file, ...args], { encoding: 'utf-8', env, timeout })
  return { code: r.status, out: r.stdout, err: r.stderr, timedOut: r.error !== undefined }
}
