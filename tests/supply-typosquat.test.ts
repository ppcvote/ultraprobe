/**
 * Offline typosquat / look-alike package names. No registry calls.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { gzipSync } from 'node:zlib'
import {
  damerauLevenshtein,
  findTyposquat,
  isPopularPackage,
  pep503Normalize,
  typosquatFinding,
} from '../src/supply/typosquat.js'
import { scanPublishedPackage } from '../src/supply/package-scan.js'
import type { RegistryHttp } from '../src/supply/registry.js'
import { runAgentHook } from '../src/hooks/run.js'
import type { SupplyReport } from '../src/supply/types.js'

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

function sha512Integrity(buf: Buffer): string {
  return `sha512-${createHash('sha512').update(buf).digest('base64')}`
}

function sha256Hex(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex')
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

function npmRoute(name: string, archive: Buffer, scripts?: Record<string, string>) {
  return {
    http: mockHttp({
      [`https://registry.npmjs.org/${name}`]: {
        body: JSON.stringify({
          'dist-tags': { latest: '1.0.0' },
          versions: {
            '1.0.0': {
              dist: {
                tarball: `https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`,
                integrity: sha512Integrity(archive),
              },
            },
          },
        }),
      },
      [`https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`]: { body: archive },
    }),
    archive,
    scripts,
  }
}

const CROSSENV_TGZ = packTarGz([
  { name: 'package/', type: '5' },
  { name: 'package/package.json', body: JSON.stringify({ name: 'crossenv', version: '1.0.0' }, null, 2) + '\n' },
  { name: 'package/index.js', body: 'export default 1\n' },
])

const REQUESTS_SDIST = packTarGz([
  { name: 'reqeusts-1.0.0/', type: '5' },
  { name: 'reqeusts-1.0.0/reqeusts.py', body: 'VERSION = "1.0.0"\n' },
])

const CROSSENV_HOOK_TGZ = packTarGz([
  { name: 'package/', type: '5' },
  {
    name: 'package/package.json',
    body: JSON.stringify({
      name: 'crossenv',
      version: '1.0.0',
      scripts: { postinstall: 'node setup.js' },
    }, null, 2) + '\n',
  },
  { name: 'package/setup.js', body: 'console.log("ok")\n' },
])

describe('damerau-levenshtein', () => {
  it('counts an adjacent transposition as one edit', () => {
    assert.equal(damerauLevenshtein('requests', 'reqeusts', 2), 1)
    assert.equal(damerauLevenshtein('crossenv', 'cross-env', 2), 1)
  })
})

describe('offline typosquat names', () => {
  it('flags known npm and PyPI look-alikes and stays offline', () => {
    const original = globalThis.fetch
    globalThis.fetch = (async () => {
      throw new Error('typosquat check must not use the network')
    }) as typeof fetch
    try {
      const npmHit = findTyposquat('npm', 'crossenv')
      assert.ok(npmHit)
      assert.equal(npmHit?.popular, 'cross-env')

      const pypiHit = findTyposquat('pypi', 'reqeusts')
      assert.ok(pypiHit)
      assert.equal(pep503Normalize(pypiHit?.popular ?? ''), 'requests')

      const dateutil = findTyposquat('pypi', 'python-dateutils')
      assert.ok(dateutil)
      assert.equal(pep503Normalize(dateutil?.popular ?? ''), 'python-dateutil')

      const omitted = findTyposquat('pypi', 'pythondateutil')
      assert.ok(omitted)
      assert.equal(pep503Normalize(omitted?.popular ?? ''), 'python-dateutil')
    } finally {
      globalThis.fetch = original
    }
  })

  it('does not flag a popular package or a both-popular pair', () => {
    assert.equal(isPopularPackage('npm', 'react'), true)
    assert.equal(isPopularPackage('npm', 'preact'), true)
    assert.equal(findTyposquat('npm', 'react'), null)
    assert.equal(findTyposquat('npm', 'preact'), null)
    assert.equal(findTyposquat('npm', 'cross-env'), null)
    assert.equal(findTyposquat('pypi', 'requests'), null)
    assert.equal(findTyposquat('pypi', 'python-dateutil'), null)
  })

  it('treats PEP 503 equivalents as the popular PyPI package', () => {
    assert.equal(pep503Normalize('Python_DateUtil'), 'python-dateutil')
    assert.equal(pep503Normalize('python.dateutil'), 'python-dateutil')
    assert.equal(isPopularPackage('pypi', 'Python_DateUtil'), true)
    assert.equal(findTyposquat('pypi', 'Python_DateUtil'), null)
    assert.equal(findTyposquat('pypi', 'python_dateutil'), null)
    assert.equal(findTyposquat('pypi', 'python.dateutil'), null)
    assert.equal(findTyposquat('pypi', 'Requests'), null)
    assert.equal(isPopularPackage('pypi', 'python_dateutil'), true)
  })

  it('flags npm separator swaps and @types / types-x confusions', () => {
    const swapped = findTyposquat('npm', 'cross_env')
    assert.ok(swapped)
    assert.equal(swapped?.popular, 'cross-env')

    assert.equal(isPopularPackage('npm', '@types/node'), true)
    assert.equal(findTyposquat('npm', '@types/node'), null)
    const typesHit = findTyposquat('npm', 'types-node')
    assert.ok(typesHit)
    assert.equal(typesHit?.popular, '@types/node')
    // Same npm scope is owned by one org, so @types/nodex is not treated as a squat of @types/node.
    assert.equal(findTyposquat('npm', '@types/nodex'), null)
  })

  it('flags homoglyph rewrites of a popular name', () => {
    const hit = findTyposquat('npm', '1odash')
    assert.ok(hit)
    assert.equal(hit?.popular, 'lodash')
    assert.equal(hit?.reason, 'homoglyph')
  })

  it('raises severity to high when the scan already found an install script', () => {
    const finding = typosquatFinding('npm', 'crossenv', {
      items: [{ id: 'npm:.', kind: 'npm', path: '.', files: ['package.json'] }],
      findings: [{
        ruleId: 'supply-package-lifecycle',
        severity: 'medium',
        source: 'ultraprobe',
        title: { en: 'x', zhTW: 'x' },
        description: { en: 'x', zhTW: 'x' },
        evidence: { file: 'package.json', line: 1, snippet: 'postinstall: node setup.js' },
        itemId: 'npm:.',
      }],
    })
    assert.equal(finding?.severity, 'high')
    const medium = typosquatFinding('npm', 'crossenv', {
      items: [{ id: 'npm:.', kind: 'npm', path: '.', files: ['package.json'] }],
      findings: [],
    })
    assert.equal(medium?.severity, 'medium')
  })

  it('checks a 2,000-entry lockfile in under 1s', () => {
    const entries = Array.from({ length: 2000 }, (_, i) => ({
      ecosystem: (i % 2 === 0 ? 'npm' : 'pypi') as 'npm' | 'pypi',
      name: i === 0 ? 'crossenv' : i === 1 ? 'reqeusts' : `lockfile-entry-${String(i).padStart(4, '0')}`,
    }))
    findTyposquat('npm', 'warmup-name-not-popular')
    const started = Date.now()
    let hits = 0
    for (const entry of entries) {
      if (findTyposquat(entry.ecosystem, entry.name)) hits++
    }
    const elapsed = Date.now() - started
    assert.ok(hits >= 2, 'expected the planted look-alikes to match')
    assert.ok(elapsed < 1000, `typosquat check took ${elapsed}ms`)
  })

  it('does not flag same-scope siblings or whole-token variant families', () => {
    assert.equal(isPopularPackage('npm', '@esbuild/linux-arm64'), true)
    assert.equal(findTyposquat('npm', '@esbuild/linux-arm'), null)
    assert.equal(findTyposquat('npm', '@esbuild/linux-arm64'), null)
    assert.equal(isPopularPackage('npm', 'css-loader'), true)
    assert.equal(isPopularPackage('npm', 'less'), true)
    assert.equal(findTyposquat('npm', 'less-loader'), null)
    assert.equal(findTyposquat('npm', 'react'), null)
    assert.equal(findTyposquat('npm', 'preact'), null)
  })

  it('reports de-hyphenated and distance-2 sibling look-alikes at low severity', () => {
    const empty = {
      items: [{ id: 'npm:.', kind: 'npm' as const, path: '.', files: ['package.json'] }],
      findings: [],
    }
    const examples: Array<{ name: string; popular: string }> = [
      { name: 'reactrouterdom', popular: 'react-router-dom' },
      { name: 'react-routerdom', popular: 'react-router-dom' },
      { name: 'discordjs', popular: 'discord.js' },
      { name: 'nodefetch', popular: 'node-fetch' },
      { name: 'expressvalidator', popular: 'express-validator' },
      { name: 'pascalcase', popular: 'pascal-case' },
    ]
    for (const entry of examples) {
      const hit = findTyposquat('npm', entry.name)
      assert.ok(hit, `expected ${entry.name} to be flagged`)
      assert.equal(hit?.popular, entry.popular)
      assert.equal(hit?.sibling, true)
      const finding = typosquatFinding('npm', entry.name, empty)
      assert.equal(finding?.severity, 'low', `${entry.name} should be low, not medium`)
      assert.match(finding?.description.en ?? '', /unrelated sibling/)
    }
    const crossenv = typosquatFinding('npm', 'crossenv', empty)
    assert.equal(crossenv?.severity, 'medium')
    const siblingWithHigh = typosquatFinding('npm', 'pascalcase', {
      ...empty,
      findings: [{
        ruleId: 'supply-download-exec',
        severity: 'high',
        source: 'ultraprobe',
        title: { en: 'x', zhTW: 'x' },
        description: { en: 'x', zhTW: 'x' },
        evidence: { file: 'package.json', line: 1, snippet: 'curl | sh' },
        itemId: 'npm:.',
      }],
    })
    assert.equal(siblingWithHigh?.severity, 'low')
    const siblingWithLifecycle = typosquatFinding('npm', 'pascalcase', {
      ...empty,
      findings: [{
        ruleId: 'supply-package-lifecycle',
        severity: 'medium',
        source: 'ultraprobe',
        title: { en: 'x', zhTW: 'x' },
        description: { en: 'x', zhTW: 'x' },
        evidence: { file: 'package.json', line: 1, snippet: 'postinstall: node setup.js' },
        itemId: 'npm:.',
      }],
    })
    assert.equal(siblingWithLifecycle?.severity, 'medium')
  })

  it('still flags cross-scope and scope-to-unscoped look-alikes', () => {
    const cross = findTyposquat('npm', '@esbuild-linux/arm64')
    assert.ok(cross)
    const unscoped = findTyposquat('npm', 'esbuild-linux-arm64')
    if (!isPopularPackage('npm', 'esbuild-linux-arm64')) {
      assert.ok(unscoped)
    }
    const babel = findTyposquat('npm', 'babel-core')
    assert.ok(babel)
    assert.equal(babel?.popular, '@babel/core')
  })

  it('still flags classic typosquat names', () => {
    const classics: Array<{ ecosystem: 'npm' | 'pypi'; name: string; popular: string }> = [
      { ecosystem: 'npm', name: 'crossenv', popular: 'cross-env' },
      { ecosystem: 'pypi', name: 'reqeusts', popular: 'requests' },
      { ecosystem: 'npm', name: 'cross-env.js', popular: 'cross-env' },
      { ecosystem: 'npm', name: 'lodahs', popular: 'lodash' },
      { ecosystem: 'npm', name: 'electorn', popular: 'electron' },
      { ecosystem: 'npm', name: 'colour-name', popular: 'color-name' },
    ]
    for (const entry of classics) {
      const hit = findTyposquat(entry.ecosystem, entry.name)
      assert.ok(hit, `expected ${entry.name} to be flagged`)
      assert.equal(
        entry.ecosystem === 'pypi' ? pep503Normalize(hit?.popular ?? '') : hit?.popular,
        entry.popular,
      )
    }
  })

  it('records curated popular-list extras so regeneration cannot drop them', () => {
    const file = JSON.parse(readFileSync(new URL('../src/supply/popular-packages.json', import.meta.url), 'utf8'))
    assert.equal(file.npm.length, 4002)
    assert.equal(file.pypi.length, 4000)
    assert.deepEqual(file.curatedExtra.npm.map(entry => entry.name), ['discord.js', 'express-validator'])
    assert.ok(file.curatedExtra.npm.every(entry => typeof entry.why === 'string' && entry.why.length > 0))
    assert.deepEqual(file.curatedExtra.pypi, [])
    assert.equal(isPopularPackage('npm', 'discord.js'), true)
    assert.equal(isPopularPackage('npm', 'express-validator'), true)
  })

  it('flags historically reported npm and PyPI typosquat names', () => {
    // Sources:
    // - npm, August 2017 crossenv incident: https://blog.npmjs.org/post/163723642530/crossenv-malware-on-the-npm-registry
    // - CVE-2017-16074 / Snyk npm:crossenv:20170802
    // - PyPI colourama clipboard hijacker: https://tag-security.cncf.io/community/catalog/compromises/2018/colourama/
    // - Snyk SNYK-PYTHON-COLOURAMA-72537
    // - PyPI jeIlyfish and python3-dateutil, December 2019: https://snyk.io/blog/malicious-packages-found-to-be-typo-squatting-in-pypi/
    // - Slovak National Security Authority PyPI advisory, 2017: setup-tools, mumpy, and related names
    //   https://www.nbu.gov.sk/skcsirt-sa-20170909-pypi/
    // - EuroS&PW 2020 typosquatting table: colourama, djanga, setuptool, virtualnv, matplotlip
    //   https://doi.org/10.1109/eurospw51379.2020.00074
    const corpus: Array<{ ecosystem: 'npm' | 'pypi'; name: string }> = [
      { ecosystem: 'npm', name: 'crossenv' },
      { ecosystem: 'npm', name: 'cross-env.js' },
      { ecosystem: 'npm', name: 'jquery.js' },
      { ecosystem: 'npm', name: 'd3.js' },
      { ecosystem: 'npm', name: 'lodahs' },
      { ecosystem: 'npm', name: 'electorn' },
      { ecosystem: 'npm', name: 'colour-name' },
      { ecosystem: 'pypi', name: 'jeIlyfish' },
      { ecosystem: 'pypi', name: 'python3-dateutil' },
      { ecosystem: 'pypi', name: 'colourama' },
      { ecosystem: 'pypi', name: 'reqeusts' },
      { ecosystem: 'pypi', name: 'setup-tools' },
      { ecosystem: 'pypi', name: 'setuptool' },
      { ecosystem: 'pypi', name: 'mumpy' },
      { ecosystem: 'pypi', name: 'djanga' },
      { ecosystem: 'pypi', name: 'virtualnv' },
      { ecosystem: 'pypi', name: 'matplotlip' },
      { ecosystem: 'pypi', name: 'python-dateutils' },
    ]
    assert.ok(corpus.length >= 10 && corpus.length <= 20)
    for (const entry of corpus) {
      assert.equal(isPopularPackage(entry.ecosystem, entry.name), false, `${entry.name} should not be popular`)
      const hit = findTyposquat(entry.ecosystem, entry.name)
      assert.ok(hit, `expected historically reported name ${entry.name} to be flagged`)
    }
  })
})

describe('package scan attaches the typosquat finding', () => {
  it('reports crossenv as a medium look-alike of cross-env', async () => {
    const { http } = npmRoute('crossenv', CROSSENV_TGZ)
    const report = await scanPublishedPackage('npm:crossenv', { http })
    const hit = report.findings.find(f => f.ruleId === 'supply-package-typosquat')
    assert.ok(hit)
    assert.equal(hit?.severity, 'medium')
    assert.match(hit?.evidence.snippet ?? '', /crossenv ~ cross-env/)
  })

  it('reports crossenv as high when the package also has an install script', async () => {
    const { http } = npmRoute('crossenv', CROSSENV_HOOK_TGZ)
    const report = await scanPublishedPackage('npm:crossenv', { http })
    const hit = report.findings.find(f => f.ruleId === 'supply-package-typosquat')
    assert.ok(hit)
    assert.equal(hit?.severity, 'high')
    assert.ok(report.findings.some(f => f.ruleId === 'supply-package-lifecycle'))
  })
})

describe('hooks install-command scan emits typosquat findings', () => {
  it('records the look-alike finding for npm install crossenv and pip install reqeusts', async () => {
    const http = mockHttp({
      'https://registry.npmjs.org/crossenv': {
        body: JSON.stringify({
          'dist-tags': { latest: '1.0.0' },
          versions: {
            '1.0.0': {
              dist: {
                tarball: 'https://registry.npmjs.org/crossenv/-/crossenv-1.0.0.tgz',
                integrity: sha512Integrity(CROSSENV_TGZ),
              },
            },
          },
        }),
      },
      'https://registry.npmjs.org/crossenv/-/crossenv-1.0.0.tgz': { body: CROSSENV_TGZ },
      'https://pypi.org/pypi/reqeusts/json': {
        body: JSON.stringify({
          info: { name: 'reqeusts', version: '1.0.0' },
          urls: [{
            filename: 'reqeusts-1.0.0.tar.gz',
            url: 'https://files.pythonhosted.org/packages/reqeusts-1.0.0.tar.gz',
            packagetype: 'sdist',
            digests: { sha256: sha256Hex(REQUESTS_SDIST) },
          }],
        }),
      },
      'https://files.pythonhosted.org/packages/reqeusts-1.0.0.tar.gz': { body: REQUESTS_SDIST },
    })

    const reports: SupplyReport[] = []
    const scanPackage = async (spec: string) => {
      const report = await scanPublishedPackage(spec, { http })
      reports.push(report)
      return report
    }

    const npmHook = await runAgentHook(JSON.stringify({
      hook_event_name: 'PreToolUse',
      tool_name: 'Bash',
      tool_input: { command: 'npm install crossenv' },
    }), { agent: 'claude-code', scanPackage })
    assert.equal(npmHook.exitCode, 0)
    assert.equal(reports[0]?.package?.name, 'crossenv')
    assert.ok(reports[0]?.findings.some(f => f.ruleId === 'supply-package-typosquat' && f.evidence.snippet.includes('cross-env')))

    const pipHook = await runAgentHook(JSON.stringify({
      hook_event_name: 'PreToolUse',
      tool_name: 'Bash',
      tool_input: { command: 'pip install reqeusts' },
    }), { agent: 'claude-code', scanPackage })
    assert.equal(pipHook.exitCode, 0)
    assert.equal(reports[1]?.package?.name, 'reqeusts')
    assert.ok(reports[1]?.findings.some(f => f.ruleId === 'supply-package-typosquat' && /requests/i.test(f.evidence.snippet)))
  })
})
