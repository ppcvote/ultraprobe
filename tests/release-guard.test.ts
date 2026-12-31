/**
 * Release guard and workflow invariant checks. These tests never publish.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import { AddressInfo } from 'node:net'
import { fileURLToPath } from 'node:url'
import { checkReleaseWorkflow } from '../scripts/check-release-workflow.mjs'
import {
  assertTagMatchesVersion,
  assertVersionNotPublished,
  parseArgs,
  readPackageVersion,
} from '../scripts/release-guard.mjs'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const PKG = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { name: string; version: string }

function guard(...args: string[]) {
  return spawnSync(process.execPath, ['scripts/release-guard.mjs', ...args], {
    cwd: ROOT,
    encoding: 'utf8',
  })
}

describe('release-guard', () => {
  it('reads the same version from package.json and package-lock.json', () => {
    const info = readPackageVersion(ROOT)
    assert.equal(info.name, PKG.name)
    assert.equal(info.version, PKG.version)
  })

  it('accepts the matching v* tag for this package', () => {
    assertTagMatchesVersion(`v${PKG.version}`, PKG.version)
    const result = guard('--tag', `v${PKG.version}`)
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stdout, new RegExp(`${PKG.name}@${PKG.version} matches tag v${PKG.version}`))
  })

  it('refuses a tag that does not match package.json', () => {
    assert.throws(() => assertTagMatchesVersion('v0.0.0', PKG.version), /does not match package.json version/)
    const result = guard('--tag', 'v0.0.0')
    assert.equal(result.status, 1)
    assert.match(result.stderr, /does not match package.json version/)
  })

  it('refuses a branch name or unsigned-looking non-tag', () => {
    const result = guard('--tag', 'main')
    assert.equal(result.status, 1)
    assert.match(result.stderr, /tag must look like vX.Y.Z/)
  })

  it('parses registry flags', () => {
    const opts = parseArgs(['--tag', 'v1.2.3', '--check-registry', '--registry', 'http://127.0.0.1:9'])
    assert.equal(opts.checkRegistry, true)
    assert.equal(opts.registry, 'http://127.0.0.1:9')
  })

  it('refuses a version that the registry already serves', async () => {
    const server = createServer((req, res) => {
      if (req.url === `/${PKG.name}/${PKG.version}`) {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ version: PKG.version }))
        return
      }
      res.writeHead(404)
      res.end()
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address() as AddressInfo
    try {
      await assert.rejects(
        () => assertVersionNotPublished(PKG.name, PKG.version, `http://127.0.0.1:${port}`),
        /already published/,
      )
      await assertVersionNotPublished(PKG.name, '0.0.0-not-published', `http://127.0.0.1:${port}`)
    } finally {
      await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()))
    }
  })
})

describe('release workflow invariants', () => {
  it('the committed workflow publishes only from tags, with OIDC and provenance', () => {
    const source = readFileSync(new URL('../.github/workflows/release.yml', import.meta.url), 'utf8')
    assert.deepEqual(checkReleaseWorkflow(source), [])
  })

  it('rejects a workflow that would publish from a pull request or a token', () => {
    const bad = `
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - run: npm publish
        env:
          NODE_AUTH_TOKEN: \${{ secrets.NPM_TOKEN }}
`
    const errors = checkReleaseWorkflow(bad)
    assert.ok(errors.some(e => /pull requests/.test(e)))
    assert.ok(errors.some(e => /branch pushes/.test(e)))
    assert.ok(errors.some(e => /token/.test(e)))
  })
})
