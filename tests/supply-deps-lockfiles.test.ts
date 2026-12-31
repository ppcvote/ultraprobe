/**
 * Synthetic lockfile parsers for supply --deps. No network, no third-party lockfile copies.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  collectDeclaredDeps,
  parsePoetryLock,
  parsePnpmLock,
  parseUvLock,
  parseYarnLock,
} from '../src/supply/deps-manifest.js'
import { MAX_LOCKFILE_BYTES, MAX_LOCKFILE_LINES } from '../src/supply/deps-lockfiles.js'
import { diffDeclaredDeps, scanDependencyDiff } from '../src/supply/deps-scan.js'
import type { RegistryHttp } from '../src/supply/registry.js'
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), 'fixtures/supply/lockfiles')

function fixture(name: string): string {
  return readFileSync(join(ROOT, name), 'utf8')
}

function tarHeader(name: string, size: number, type = '0'): Buffer {
  const buf = Buffer.alloc(512)
  buf.write(name.slice(0, 100), 0)
  buf.write('0000644\0', 100)
  buf.write('0000000\0', 108)
  buf.write('0000000\0', 116)
  buf.write(size.toString(8).padStart(11, '0') + '\0', 124)
  buf.write('00000000000\0', 136)
  buf.write('        ', 148)
  buf[156] = type.charCodeAt(0)
  buf.write('ustar\0', 257)
  buf.write('00', 263)
  let sum = 0
  for (const b of buf) sum += b
  buf.write(sum.toString(8).padStart(6, '0') + '\0 ', 148)
  return buf
}

function tarFile(name: string, body: string | Buffer, type = '0'): Buffer {
  const data = Buffer.isBuffer(body) ? body : Buffer.from(body)
  const pad = (512 - (data.length % 512)) % 512
  return Buffer.concat([tarHeader(name, data.length, type), data, Buffer.alloc(pad)])
}

function packTarGz(files: Array<{ name: string; body?: string; type?: string }>): Buffer {
  const parts = files.map(file => tarFile(file.name, file.body ?? '', file.type ?? (file.name.endsWith('/') ? '5' : '0')))
  parts.push(Buffer.alloc(1024))
  return gzipSync(Buffer.concat(parts))
}

const BENIGN_TGZ = packTarGz([
  { name: 'package/', type: '5' },
  { name: 'package/package.json', body: JSON.stringify({ name: 'benign-scan-pkg', version: '1.0.0' }, null, 2) + '\n' },
  { name: 'package/index.js', body: 'export function add(a, b) { return a + b }\n' },
])

function sha512Integrity(buf: Buffer): string {
  return `sha512-${createHash('sha512').update(buf).digest('base64')}`
}

function mockHttp(routes: Record<string, { status?: number; body: Buffer | string }>): RegistryHttp {
  return {
    async get(url) {
      const hit = routes[url.href] ?? routes[url.pathname]
      if (!hit) throw new Error(`unexpected URL ${url.href}`)
      const body = typeof hit.body === 'string' ? Buffer.from(hit.body) : hit.body
      return { status: hit.status ?? 200, body }
    },
  }
}

function git(cwd: string, args: string[]): void {
  const result = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'UltraProbe',
      GIT_AUTHOR_EMAIL: 'test@example.invalid',
      GIT_COMMITTER_NAME: 'UltraProbe',
      GIT_COMMITTER_EMAIL: 'test@example.invalid',
    },
  })
  assert.equal(result.status, 0, result.stderr || result.stdout)
}

function makeRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-lock-'))
  git(dir, ['init'])
  git(dir, ['config', 'user.email', 'test@example.invalid'])
  git(dir, ['config', 'user.name', 'UltraProbe'])
  git(dir, ['config', 'commit.gpgsign', 'false'])
  return dir
}

function commitAll(dir: string, message: string): void {
  git(dir, ['add', '-A'])
  git(dir, ['commit', '-m', message])
}

describe('pnpm lockfile parsing', () => {
  for (const [label, file] of [['v6', 'pnpm-v6.yaml'], ['v9', 'pnpm-v9.yaml']] as const) {
    it(`reads registry pins, aliases, and scoped names from pnpm ${label}`, () => {
      const deps = parsePnpmLock('pnpm-lock.yaml', fixture(file))
      assert.equal(deps.find(d => d.name === 'benign-scan-pkg' && !d.skip)?.pinned, '1.0.0')
      assert.equal(deps.find(d => d.name === '@scope/pkg' && !d.skip)?.pinned, '2.0.0')
      assert.equal(deps.some(d => d.name === 'alias-pkg'), false)
      assert.equal(deps.find(d => d.name === 'from-git')?.skip, 'git')
      assert.equal(deps.find(d => d.name === 'from-file')?.skip, 'file')
      assert.equal(deps.find(d => d.name === 'from-url')?.skip, 'url')
      assert.ok(deps.some(d => d.name === 'from-work' && (d.skip === 'link' || d.skip === 'workspace')))
      assert.equal(deps.find(d => d.name === 'from-link')?.skip, 'link')
      assert.equal(deps.find(d => d.name === 'from-patch')?.skip, 'patch')
    })
  }

  it('skips an unknown pnpm lockfile version with a clear reason', () => {
    const deps = parsePnpmLock('pnpm-lock.yaml', "lockfileVersion: '5.4'\npackages:\n  /left-pad@1.3.0:\n    resolution: {integrity: sha512-aaa}\n")
    assert.equal(deps[0]?.skip, 'lockfile')
    assert.match(deps[0]?.skipReason ?? '', /unsupported pnpm lockfile version 5\.4/)
  })

  it('pins pnpm importer versions that carry a peer suffix', () => {
    const deps = parsePnpmLock('pnpm-lock.yaml', [
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    dependencies:',
      '      eslint:',
      '        specifier: 9.29.0',
      '        version: 9.29.0(jiti@2.7.0)',
      'packages:',
      '  eslint@9.29.0:',
      '    resolution: {integrity: sha512-aaa}',
      '',
    ].join('\n'))
    const eslint = deps.filter(d => d.name === 'eslint' && !d.skip)
    assert.ok(eslint.length >= 1)
    assert.ok(eslint.every(d => d.pinned === '9.29.0'))
  })
})

describe('yarn lockfile parsing', () => {
  it('reads classic yarn.lock registry pins, aliases, and scoped names', () => {
    const deps = parseYarnLock('yarn.lock', fixture('yarn-v1.lock'))
    assert.equal(deps.find(d => d.name === 'benign-scan-pkg' && !d.skip)?.pinned, '1.0.0')
    assert.equal(deps.find(d => d.name === '@scope/pkg' && !d.skip)?.pinned, '2.0.0')
    assert.equal(deps.some(d => d.name === 'alias-pkg'), false)
    assert.equal(deps.find(d => d.name === 'from-git')?.skip, 'git')
    assert.equal(deps.find(d => d.name === 'from-file')?.skip, 'file')
    assert.equal(deps.find(d => d.name === 'from-url')?.skip, 'url')
    assert.equal(deps.find(d => d.name === 'from-link')?.skip, 'link')
    assert.equal(deps.find(d => d.name === 'from-patch')?.skip, 'patch')
  })

  it('reads Berry yarn.lock registry pins, aliases, and scoped names', () => {
    const deps = parseYarnLock('yarn.lock', fixture('yarn-berry.lock'))
    assert.equal(deps.find(d => d.name === 'benign-scan-pkg' && !d.skip)?.pinned, '1.0.0')
    assert.equal(deps.find(d => d.name === '@scope/pkg' && !d.skip)?.pinned, '2.0.0')
    assert.equal(deps.some(d => d.name === 'alias-pkg'), false)
    assert.equal(deps.find(d => d.name === 'from-git')?.skip, 'git')
    assert.equal(deps.find(d => d.name === 'from-file')?.skip, 'file')
    assert.equal(deps.find(d => d.name === 'from-url')?.skip, 'url')
    assert.equal(deps.find(d => d.name === 'from-work')?.skip, 'workspace')
    assert.equal(deps.find(d => d.name === 'from-link')?.skip, 'link')
    assert.equal(deps.find(d => d.name === 'from-patch')?.skip, 'patch')
  })

  it('skips an unknown yarn lockfile format with a clear reason', () => {
    const deps = parseYarnLock('yarn.lock', 'not a yarn lockfile\n')
    assert.equal(deps[0]?.skip, 'lockfile')
    assert.match(deps[0]?.skipReason ?? '', /unsupported yarn lockfile format/)
  })

  it('skips an unknown Berry metadata version with a clear reason', () => {
    const deps = parseYarnLock('yarn.lock', '__metadata:\n  version: 99\n  cacheKey: 10c0\n')
    assert.equal(deps[0]?.skip, 'lockfile')
    assert.match(deps[0]?.skipReason ?? '', /unsupported yarn lockfile metadata version 99/)
  })

  it('reads Berry lockfiles with metadata version 10', () => {
    const deps = parseYarnLock('yarn.lock', fixture('yarn-berry.lock').replace('version: 8', 'version: 10'))
    assert.equal(deps.find(d => d.name === 'benign-scan-pkg' && !d.skip)?.pinned, '1.0.0')
    assert.equal(deps.find(d => d.name === '@scope/pkg' && !d.skip)?.pinned, '2.0.0')
  })
})

describe('Python lockfile parsing', () => {
  it('reads uv.lock registry pins and skips git, file, and url sources', () => {
    const deps = parseUvLock('uv.lock', fixture('uv-v1.lock'))
    assert.equal(deps.find(d => d.name === 'six')?.pinned, '1.16.0')
    assert.equal(deps.find(d => d.name === 'from-git')?.skip, 'git')
    assert.equal(deps.find(d => d.name === 'from-file')?.skip, 'file')
    assert.equal(deps.find(d => d.name === 'from-url')?.skip, 'url')
    assert.equal(deps.find(d => d.name === 'app')?.skip, 'file')
  })

  it('reads poetry.lock registry pins and skips git, file, and url sources', () => {
    const deps = parsePoetryLock('poetry.lock', fixture('poetry-v2.lock'))
    assert.equal(deps.find(d => d.name === 'six')?.pinned, '1.16.0')
    assert.equal(deps.find(d => d.name === 'from-git')?.skip, 'git')
    assert.equal(deps.find(d => d.name === 'from-file')?.skip, 'file')
    assert.equal(deps.find(d => d.name === 'from-url')?.skip, 'url')
  })

  it('skips unknown uv and poetry lockfile versions', () => {
    const uv = parseUvLock('uv.lock', 'version = 9\n\n[[package]]\nname = "six"\nversion = "1.16.0"\n')
    assert.match(uv[0]?.skipReason ?? '', /unsupported uv lockfile version 9/)
    const poetry = parsePoetryLock('poetry.lock', '[[package]]\nname = "six"\nversion = "1.16.0"\n\n[metadata]\nlock-version = "3.0"\n')
    assert.match(poetry[0]?.skipReason ?? '', /unsupported poetry lockfile version 3\.0/)
  })
})

describe('lockfile merge, limits, and malformed input', () => {
  it('lets pnpm, yarn, uv, and poetry pins win over manifest ranges', () => {
    const npm = collectDeclaredDeps(new Map([
      ['package.json', JSON.stringify({ dependencies: { 'benign-scan-pkg': '^1.0.0' } })],
      ['pnpm-lock.yaml', fixture('pnpm-v9.yaml')],
    ]))
    assert.equal(npm.find(d => d.name === 'benign-scan-pkg')?.pinned, '1.0.0')
    assert.equal(npm.filter(d => d.name === 'benign-scan-pkg' && !d.skip).length, 1)

    const yarn = collectDeclaredDeps(new Map([
      ['package.json', JSON.stringify({ dependencies: { 'benign-scan-pkg': '^1.0.0' } })],
      ['yarn.lock', fixture('yarn-v1.lock')],
    ]))
    assert.equal(yarn.find(d => d.name === 'benign-scan-pkg')?.pinned, '1.0.0')

    const uv = collectDeclaredDeps(new Map([
      ['pyproject.toml', '[project]\ndependencies = ["six>=1.0"]\n'],
      ['uv.lock', fixture('uv-v1.lock')],
    ]))
    assert.equal(uv.find(d => d.name === 'six')?.pinned, '1.16.0')
    assert.equal(uv.filter(d => d.name === 'six' && !d.skip).length, 1)

    const poetry = collectDeclaredDeps(new Map([
      ['pyproject.toml', '[tool.poetry.dependencies]\nsix = "^1.0"\n'],
      ['poetry.lock', fixture('poetry-v2.lock')],
    ]))
    assert.equal(poetry.find(d => d.name === 'six')?.pinned, '1.16.0')
  })

  it('diffs lockfile pins against the base inventory', () => {
    const base = collectDeclaredDeps(new Map([
      ['pnpm-lock.yaml', "lockfileVersion: '9.0'\npackages:\n  keep-pkg@1.0.0:\n    resolution: {integrity: sha512-aaa}\n"],
    ]))
    const current = collectDeclaredDeps(new Map([
      ['pnpm-lock.yaml', "lockfileVersion: '9.0'\npackages:\n  keep-pkg@1.0.0:\n    resolution: {integrity: sha512-aaa}\n  added-pkg@2.0.0:\n    resolution: {integrity: sha512-bbb}\n"],
    ]))
    const diff = diffDeclaredDeps(current, base)
    assert.deepEqual(diff.scan.map(d => d.name), ['added-pkg'])
  })

  it('does not crash on malformed lockfiles', () => {
    assert.doesNotThrow(() => parsePnpmLock('pnpm-lock.yaml', '::::\n\t\t{{'))
    assert.doesNotThrow(() => parseYarnLock('yarn.lock', '::::\nversion'))
    assert.doesNotThrow(() => parseUvLock('uv.lock', '[[package]\nname ='))
    assert.doesNotThrow(() => parsePoetryLock('poetry.lock', '[[package]\nname ='))
    assert.equal(parsePnpmLock('pnpm-lock.yaml', '::::\n')[0]?.skip, 'lockfile')
  })

  it('skips oversized and overlong lockfiles without hanging', () => {
    const huge = `lockfileVersion: '9.0'\n${'x'.repeat(MAX_LOCKFILE_BYTES)}\n`
    const oversized = parsePnpmLock('pnpm-lock.yaml', huge)
    assert.equal(oversized[0]?.skip, 'lockfile')
    assert.match(oversized[0]?.skipReason ?? '', /size cap/)

    const long = `lockfileVersion: '9.0'\n${'\n'.repeat(MAX_LOCKFILE_LINES + 2)}`
    const overlong = parsePnpmLock('pnpm-lock.yaml', long)
    assert.equal(overlong[0]?.skip, 'lockfile')
    assert.match(overlong[0]?.skipReason ?? '', /line cap/)
  })
})

describe('lockfile git diff scan', () => {
  it('scans a package added through a pnpm lockfile pin', async () => {
    const dir = makeRepo()
    try {
      writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0' }))
      writeFileSync(join(dir, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\npackages: {}\n")
      commitAll(dir, 'base')
      writeFileSync(join(dir, 'package.json'), JSON.stringify({
        name: 'app',
        version: '1.0.0',
        dependencies: { 'benign-scan-pkg': '^1.0.0' },
      }))
      writeFileSync(join(dir, 'pnpm-lock.yaml'), [
        "lockfileVersion: '9.0'",
        'packages:',
        '  benign-scan-pkg@1.0.0:',
        '    resolution: {integrity: sha512-aaa}',
        '',
      ].join('\n'))
      const http = mockHttp({
        'https://registry.npmjs.org/benign-scan-pkg/1.0.0': {
          body: JSON.stringify({
            name: 'benign-scan-pkg',
            version: '1.0.0',
            dist: {
              tarball: 'https://registry.npmjs.org/benign-scan-pkg/-/benign-scan-pkg-1.0.0.tgz',
              integrity: sha512Integrity(BENIGN_TGZ),
            },
          }),
        },
        'https://registry.npmjs.org/benign-scan-pkg/-/benign-scan-pkg-1.0.0.tgz': { body: BENIGN_TGZ },
      })
      const report = await scanDependencyDiff({ cwd: dir, http })
      assert.equal(report.deps.scanned[0]?.name, 'benign-scan-pkg')
      assert.equal(report.deps.scanned[0]?.version, '1.0.0')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
