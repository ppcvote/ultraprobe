/**
 * Safe install-command parsing. No network and no shell.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { detectPackageInstalls } from '../src/hooks/detect.js'
import { parseCommandLine } from '../src/hooks/parse.js'

describe('hooks parse', () => {
  it('keeps quoted package names as one token', () => {
    const parsed = parseCommandLine('npm install "left-pad"', 'bash')
    assert.deepEqual(parsed, [{ argv: ['npm', 'install', 'left-pad'] }])
  })

  it('returns null for an unclosed quote so the hook can pass through', () => {
    assert.equal(parseCommandLine('npm install "left-pad', 'bash'), null)
    assert.deepEqual(detectPackageInstalls('npm install "left-pad', 'bash'), [])
  })

  it('splits && lists without running a shell', () => {
    const specs = detectPackageInstalls('npm install left-pad && npm test', 'bash').map(t => t.spec)
    assert.deepEqual(specs, ['npm:left-pad'])
  })

  it('detects npm i / pnpm add / yarn add / pip install / uv add', () => {
    assert.deepEqual(detectPackageInstalls('npm i @scope/pkg@1.2.3').map(t => t.spec), ['npm:@scope/pkg@1.2.3'])
    assert.deepEqual(detectPackageInstalls('pnpm add lodash').map(t => t.spec), ['npm:lodash'])
    assert.deepEqual(detectPackageInstalls('yarn add lodash').map(t => t.spec), ['npm:lodash'])
    assert.deepEqual(detectPackageInstalls('pip install requests==2.31.0').map(t => t.spec), ['pypi:requests==2.31.0'])
    assert.deepEqual(detectPackageInstalls('uv add requests').map(t => t.spec), ['pypi:requests'])
  })

  it('skips local paths, requirement files, and bare npm install', () => {
    assert.deepEqual(detectPackageInstalls('npm install'), [])
    assert.deepEqual(detectPackageInstalls('npm install ./local-pkg'), [])
    assert.deepEqual(detectPackageInstalls('pip install -r requirements.txt'), [])
    assert.deepEqual(detectPackageInstalls('npm test'), [])
  })

  it('parses Windows cmd npm.cmd lines and quoted paths', () => {
    const specs = detectPackageInstalls('npm.cmd install left-pad', 'cmd').map(t => t.spec)
    assert.deepEqual(specs, ['npm:left-pad'])
    const quoted = parseCommandLine('"C:\\Program Files\\nodejs\\npm.cmd" install left-pad', 'cmd')
    assert.equal(quoted?.[0]?.argv[0], 'C:\\Program Files\\nodejs\\npm.cmd')
    assert.deepEqual(detectPackageInstalls('"C:\\Program Files\\nodejs\\npm.cmd" install left-pad', 'cmd').map(t => t.spec), ['npm:left-pad'])
  })

  it('parses PowerShell quoting and pip install', () => {
    const parsed = parseCommandLine("pip install 'requests'", 'powershell')
    assert.deepEqual(parsed, [{ argv: ['pip', 'install', 'requests'] }])
    assert.deepEqual(detectPackageInstalls('pip install requests', 'powershell').map(t => t.spec), ['pypi:requests'])
    assert.equal(parseCommandLine("pip install 'requests", 'powershell'), null)
  })

  it('does not treat a semicolon inside quotes as a command break', () => {
    const parsed = parseCommandLine('npm install "left-pad;evil"', 'bash')
    assert.equal(parsed?.length, 1)
    assert.equal(parsed?.[0]?.argv[2], 'left-pad;evil')
  })

  it('detects installs behind comments, wrappers, npm global flags, and extras', () => {
    assert.deepEqual(detectPackageInstalls('npm install left-pad # comment', 'bash').map(t => t.spec), ['npm:left-pad'])
    assert.deepEqual(detectPackageInstalls('sudo npm install left-pad', 'bash').map(t => t.spec), ['npm:left-pad'])
    assert.deepEqual(detectPackageInstalls('sudo -E pip install requests', 'bash').map(t => t.spec), ['pypi:requests'])
    assert.deepEqual(detectPackageInstalls('npm --prefix ./app install left-pad', 'bash').map(t => t.spec), ['npm:left-pad'])
    assert.deepEqual(detectPackageInstalls('npm install --install-links left-pad', 'bash').map(t => t.spec), ['npm:left-pad'])
    assert.deepEqual(detectPackageInstalls("pip install 'requests[security]==2.31.0'", 'bash').map(t => t.spec), ['pypi:requests==2.31.0'])
    assert.deepEqual(detectPackageInstalls('npm install lodash@^4.17.21', 'bash').map(t => t.spec), ['npm:lodash'])
    assert.deepEqual(detectPackageInstalls('& npm install left-pad', 'powershell').map(t => t.spec), ['npm:left-pad'])
  })
})
