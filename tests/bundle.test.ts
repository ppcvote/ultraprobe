/**
 * ultraprobe — Bundling: the pure scanners must work outside Node.js
 * Bundles for the browser with esbuild and runs the result.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import vm from 'node:vm'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'

const ROOT = fileURLToPath(new URL('..', import.meta.url))

async function bundle(contents: string) {
  const result = await build({
    stdin: { contents, resolveDir: ROOT, loader: 'ts' },
    bundle: true, platform: 'browser', format: 'iife', globalName: 'out', write: false, logLevel: 'silent',
  })
  return { code: result.outputFiles[0].text, warnings: result.warnings }
}

describe('Browser bundle', () => {
  it('importing only scanDefense builds without errors or warnings, and runs', async () => {
    const { code, warnings } = await bundle(`export { scanDefense } from './src/index.ts'`)
    assert.deepEqual(warnings, [])
    assert.ok(!code.includes('node:'), 'no Node.js built-in may end up in the bundle')
    const score = vm.runInNewContext(`${code}; out.scanDefense('You are a helpful assistant').checks.length`)
    assert.equal(score, 25)
  })

  it('importing the whole SDK builds too; fetchUrl explains that it needs Node.js', async () => {
    const { code } = await bundle(`export * from './src/index.ts'`)
    // A bare context has no import(), like a browser that cannot load node:http.
    const run = vm.runInNewContext(`${code}; out.fetchUrl`, { URL, AbortController, setTimeout, clearTimeout })
    await assert.rejects(() => run('https://example.com/'), /fetchUrl needs Node\.js/)
  })
})
