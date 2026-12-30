import { chmodSync, mkdirSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

/** Write a cache file with a caller-supplied hash so tests can forge a bad digest. */
export function writeRuleCacheForTest(path: string, version: string, rules: unknown[], sha256: string): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, JSON.stringify({ version, lane: 'alert', sha256, rules }), { encoding: 'utf8', mode: 0o600 })
  chmodSync(path, 0o600)
}
