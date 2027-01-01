/**
 * Package-manager config scan. Fixtures are synthetic. No network.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { discoverPkgconfigFiles, isPkgconfigFile } from '../src/supply/pkgconfig-discover.js'
import { findingsForPkgconfigText, scanPkgconfig } from '../src/supply/pkgconfig-scan.js'
import { spawnTs } from './fixtures/spawn-ts.js'

const SECRET = 'FIXTURE_SECRET_VALUE_DO_NOT_PRINT_9f3a'
const cli = (...args: string[]) => spawnTs('./run-cli.ts', args)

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
  const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-pkgconfig-'))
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

function ruleIds(text: string, file: string, root = '/repo'): string[] {
  return findingsForPkgconfigText('pkgconfig:test', file, text, root).map(f => f.ruleId)
}

function assertNoSecret(text: string): void {
  assert.equal(text.includes(SECRET), false, 'report leaked a fixture secret')
}

describe('pkgconfig discovery', () => {
  it('recognizes package-manager config names, including Windows separators', () => {
    assert.equal(isPkgconfigFile('.npmrc'), true)
    assert.equal(isPkgconfigFile('.yarnrc.yml'), true)
    assert.equal(isPkgconfigFile('pip.ini'), true)
    assert.equal(isPkgconfigFile('nested\\.pypirc'), true)
    assert.equal(isPkgconfigFile('pkg/uv.toml'), true)
    assert.equal(isPkgconfigFile('pyproject.toml'), true)
    assert.equal(isPkgconfigFile('README.md'), false)
  })

  it('finds configs and skips node_modules', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-pkg-skip-'))
    try {
      writeFileSync(join(dir, '.npmrc'), 'registry=https://registry.npmjs.org/\n')
      mkdirSync(join(dir, 'node_modules', 'pkg'), { recursive: true })
      writeFileSync(join(dir, 'node_modules', 'pkg', '.npmrc'), `_authToken=${SECRET}\n`)
      const found = discoverPkgconfigFiles(dir).files.map(f => f.path.replace(/\\/g, '/'))
      assert.deepEqual(found, ['.npmrc'])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('pkgconfig findings', () => {
  it('flags a literal _authToken as critical and masks the value', () => {
    const hits = findingsForPkgconfigText('pkgconfig:test', '.npmrc', `_authToken=${SECRET}\n`, '/repo')
    assert.equal(hits[0]?.ruleId, 'supply-pkgconfig-auth-token')
    assert.equal(hits[0]?.severity, 'critical')
    assertNoSecret(JSON.stringify(hits))
    assert.match(hits[0]?.evidence.snippet ?? '', /\[redacted\]/)
  })

  it('flags _auth, npmAuthToken, .pypirc password, and //registry/:_password', () => {
    assert.ok(ruleIds(`_auth=${SECRET}\n`, '.npmrc').includes('supply-pkgconfig-auth-token'))
    assert.ok(ruleIds(`npmAuthToken: ${SECRET}\n`, '.yarnrc.yml').includes('supply-pkgconfig-auth-token'))
    assert.ok(ruleIds(`[pypi]\npassword = ${SECRET}\n`, '.pypirc').includes('supply-pkgconfig-auth-token'))
    assert.ok(ruleIds(`//registry.npmjs.org/:_password=${SECRET}\n`, '.npmrc').includes('supply-pkgconfig-auth-token'))
  })

  it('flags plain-HTTP registries as high', () => {
    assert.ok(ruleIds('registry=http://registry.example/npm\n', '.npmrc').includes('supply-pkgconfig-http-registry'))
    assert.ok(ruleIds('[global]\nindex-url = http://pypi.example/simple\n', 'pip.conf').includes('supply-pkgconfig-http-registry'))
    assert.ok(ruleIds('npmRegistryServer: "http://registry.example"\n', '.yarnrc.yml').includes('supply-pkgconfig-http-registry'))
  })

  it('flags strict-ssl, enableStrictSsl, trusted-host, and cert outside the repo as medium', () => {
    assert.equal(findingsForPkgconfigText('t', '.npmrc', 'strict-ssl=false\n', '/repo')[0]?.severity, 'medium')
    assert.ok(ruleIds('enableStrictSsl: false\n', '.yarnrc.yml').includes('supply-pkgconfig-strict-ssl'))
    assert.ok(ruleIds('[global]\ntrusted-host = pypi.example\n', 'pip.conf').includes('supply-pkgconfig-trusted-host'))
    const outside = findingsForPkgconfigText('t', 'pip.conf', '[global]\ncert = /etc/ssl/private/ca.pem\n', '/repo')
    assert.ok(outside.some(hit => hit.ruleId === 'supply-pkgconfig-cert-outside' && hit.severity === 'medium'))
    const cafile = findingsForPkgconfigText('t', 'uv.toml', 'cafile = ../outside/ca.pem\n', '/repo')
    assert.ok(cafile.some(hit => hit.ruleId === 'supply-pkgconfig-cert-outside'))
  })

  it('flags extra-index-url mixing a private index with PyPI as medium', () => {
    const text = '[global]\nindex-url = https://pypi.example/simple\nextra-index-url = https://pypi.org/simple\n'
    const hits = findingsForPkgconfigText('t', 'pip.conf', text, '/repo')
    assert.ok(hits.some(hit => hit.ruleId === 'supply-pkgconfig-extra-index' && hit.severity === 'medium'))
  })

  it('flags explicit ignore-scripts=false and Yarn enableScripts: true as low', () => {
    const ignore = findingsForPkgconfigText('t', '.npmrc', 'ignore-scripts=false\n', '/repo')
    assert.equal(ignore[0]?.ruleId, 'supply-pkgconfig-ignore-scripts')
    assert.equal(ignore[0]?.severity, 'low')
    const yarn = findingsForPkgconfigText('t', '.yarnrc.yml', 'enableScripts: true\n', '/repo')
    assert.equal(yarn[0]?.ruleId, 'supply-pkgconfig-enable-scripts')
    assert.equal(yarn[0]?.severity, 'low')
  })

  it('reads [tool.uv] index settings in pyproject.toml', () => {
    const text = '[project]\nname = "demo"\n\n[tool.uv]\nindex-url = "http://pypi.example/simple"\n'
    assert.ok(ruleIds(text, 'pyproject.toml').includes('supply-pkgconfig-http-registry'))
    assert.deepEqual(ruleIds('[project]\nname = "demo"\nindex-url = "http://pypi.example/simple"\n', 'pyproject.toml'), [])
  })
})

describe('pkgconfig false positives', () => {
  it('ignores ${ENV} token references, https registries, and comments', () => {
    assert.deepEqual(ruleIds('_authToken=${NPM_TOKEN}\n', '.npmrc'), [])
    assert.deepEqual(ruleIds('npmAuthToken: "${NPM_TOKEN}"\n', '.yarnrc.yml'), [])
    assert.deepEqual(ruleIds('[pypi]\npassword = ${PYPI_PASSWORD}\n', '.pypirc'), [])
    assert.deepEqual(ruleIds('registry=https://registry.npmjs.org/\n', '.npmrc'), [])
    assert.deepEqual(ruleIds('[global]\nindex-url = https://pypi.org/simple\n', 'pip.conf'), [])
    assert.deepEqual(ruleIds('npmRegistryServer: "https://registry.yarnpkg.com"\n', '.yarnrc.yml'), [])
    assert.deepEqual(ruleIds(`# _authToken=${SECRET}\n; registry=http://evil.example\n`, '.npmrc'), [])
    assert.deepEqual(ruleIds('# npmAuthToken: leaked\n', '.yarnrc.yml'), [])
  })

  it('does not flag a cert path inside the repo', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-pkg-cert-'))
    try {
      mkdirSync(join(dir, 'certs'))
      writeFileSync(join(dir, 'certs', 'ca.pem'), 'not-a-real-cert\n')
      writeFileSync(join(dir, 'pip.conf'), '[global]\ncert = certs/ca.pem\n')
      const report = scanPkgconfig(dir)
      assert.equal(report.findings.some(hit => hit.ruleId === 'supply-pkgconfig-cert-outside'), false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('supply --pkgconfig', () => {
  it('reports only new findings with --base', () => {
    const dir = makeRepo()
    try {
      writeFileSync(join(dir, '.npmrc'), 'registry=https://registry.npmjs.org/\n')
      commitAll(dir, 'base')
      writeFileSync(join(dir, '.npmrc'), 'registry=http://registry.example/npm\n')
      const report = scanPkgconfig(dir, { base: 'HEAD' })
      assert.ok(report.findings.some(hit => hit.ruleId === 'supply-pkgconfig-http-registry'))
      writeFileSync(join(dir, '.npmrc'), 'registry=https://registry.npmjs.org/\nstrict-ssl=false\n')
      commitAll(dir, 'ssl')
      writeFileSync(join(dir, '.npmrc'), 'registry=https://registry.npmjs.org/\nstrict-ssl=false\nignore-scripts=false\n')
      const next = scanPkgconfig(dir, { base: 'HEAD' })
      assert.equal(next.findings.some(hit => hit.ruleId === 'supply-pkgconfig-strict-ssl'), false)
      assert.ok(next.findings.some(hit => hit.ruleId === 'supply-pkgconfig-ignore-scripts'))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('supply --pkgconfig CLI', () => {
  it('prints table, JSON, SARIF, zh-TW, and follows --fail-on', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-pkg-cli-'))
    try {
      writeFileSync(join(dir, '.npmrc'), `_authToken=${SECRET}\nregistry=https://registry.npmjs.org/\n`)
      const table = cli('supply', '--pkgconfig', dir, '--lang', 'en')
      assert.equal(table.code, 1, table.err)
      assert.match(table.out, /UltraProbe package-manager config scan/)
      assertNoSecret(table.out + table.err)

      const json = cli('supply', '--pkgconfig', dir, '-o', 'json', '--lang', 'en')
      assert.equal(json.code, 1, json.err)
      const parsed = JSON.parse(json.out) as { pkgconfig: { files: number }; findings: Array<{ ruleId: string }> }
      assert.ok(parsed.pkgconfig.files >= 1)
      assert.ok(parsed.findings.some(hit => hit.ruleId === 'supply-pkgconfig-auth-token'))
      assertNoSecret(json.out)

      const sarif = cli('supply', '--pkgconfig', dir, '-o', 'sarif', '--lang', 'zh-TW')
      assert.equal(sarif.code, 1, sarif.err)
      const log = JSON.parse(sarif.out) as { version: string }
      assert.equal(log.version, '2.1.0')
      assertNoSecret(sarif.out)

      const zh = cli('supply', '--pkgconfig', dir, '--lang', 'zh-TW')
      assert.equal(zh.code, 1, zh.err)
      assert.match(zh.out, /UltraProbe 套件管理設定掃描/)

      writeFileSync(join(dir, '.npmrc'), 'ignore-scripts=false\n')
      const low = cli('supply', '--pkgconfig', dir, '--lang', 'en')
      assert.equal(low.code, 0, low.err)
      const gated = cli('supply', '--pkgconfig', dir, '--fail-on', 'low', '--lang', 'en')
      assert.equal(gated.code, 1, gated.err)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('refuses mixed modes, missing paths, and works with --baseline', () => {
    const combo = cli('supply', '--pkgconfig', '--rules')
    assert.equal(combo.code, 2)
    assert.match(combo.err, /cannot be combined/)

    const missing = cli('supply', '--pkgconfig', join(tmpdir(), 'ultraprobe-pkg-missing-does-not-exist'))
    assert.equal(missing.code, 2)

    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-pkg-base-'))
    const baseline = join(dir, 'baseline.json')
    try {
      writeFileSync(join(dir, '.npmrc'), 'registry=http://registry.example/npm\n')
      const written = spawnTs('./run-cli.ts', ['supply', '--pkgconfig', dir, '--update-baseline', '--baseline', baseline, '--lang', 'en'])
      assert.equal(written.code, 0, written.err)
      const gated = spawnTs('./run-cli.ts', ['supply', '--pkgconfig', dir, '--baseline', baseline, '--lang', 'en', '-o', 'json'])
      assert.equal(gated.code, 0, gated.err)
      const parsed = JSON.parse(gated.out) as { summary: { findings: number; baselined?: number }; findings: Array<{ baselined?: boolean }> }
      assert.equal(parsed.summary.findings, 0)
      assert.ok((parsed.summary.baselined ?? 0) >= 1)
      assert.ok(parsed.findings.some(hit => hit.baselined === true))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
