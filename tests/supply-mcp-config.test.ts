/**
 * MCP config audit. Registry traffic is mocked. Fixture secrets must never
 * appear in test output.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnTs } from './fixtures/spawn-ts.js'
import {
  claudeDesktopConfigPath,
  discoverMcpConfigFiles,
  discoverProjectMcpConfigFiles,
  knownMcpConfigLocations,
} from '../src/supply/mcp-config-paths.js'
import { parseMcpConfigDocument, stripJsonc } from '../src/supply/mcp-config-parse.js'
import { resolveMcpServer } from '../src/supply/mcp-config-resolve.js'
import { auditMcpConfig } from '../src/supply/mcp-config-audit.js'
import { formatMcpConfigJson, formatMcpConfigSarif, formatMcpConfigTable } from '../src/supply/mcp-config-report.js'
import type { RegistryHttp } from '../src/supply/registry.js'
import type { McpServerEntry } from '../src/supply/mcp-config-parse.js'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), 'fixtures/mcp-config')
const SECRET = 'FIXTURE_SECRET_VALUE_DO_NOT_PRINT_9f3a'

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

const BENIGN_TGZ = packTarGz([
  { name: 'package/', type: '5' },
  { name: 'package/package.json', body: JSON.stringify({ name: 'benign-scan-pkg', version: '1.0.0' }, null, 2) + '\n' },
  { name: 'package/index.js', body: 'export function add(a, b) { return a + b }\n' },
])

const FS_TGZ = packTarGz([
  { name: 'package/', type: '5' },
  { name: 'package/package.json', body: JSON.stringify({ name: '@modelcontextprotocol/server-filesystem', version: '1.0.0' }, null, 2) + '\n' },
  { name: 'package/index.js', body: 'export function serve() { return 1 }\n' },
])

const PLAY_TGZ = packTarGz([
  { name: 'package/', type: '5' },
  { name: 'package/package.json', body: JSON.stringify({ name: '@playwright/mcp', version: '0.0.1' }, null, 2) + '\n' },
  { name: 'package/index.js', body: 'export function serve() { return 1 }\n' },
])

const PYPI_SDIST = packTarGz([
  { name: 'six-1.0.0/', type: '5' },
  { name: 'six-1.0.0/setup.py', body: 'from setuptools import setup\nsetup(name="six")\n' },
  { name: 'six-1.0.0/six.py', body: 'PY3 = True\n' },
])

function mockHttp(routes: Record<string, { status?: number; body: Buffer | string }>): RegistryHttp & { calls: string[] } {
  const calls: string[] = []
  let inflight = 0
  let maxInflight = 0
  const http: RegistryHttp & { calls: string[]; maxInflight: () => number } = {
    calls,
    maxInflight: () => maxInflight,
    async get(url) {
      inflight++
      maxInflight = Math.max(maxInflight, inflight)
      calls.push(url.href)
      try {
        await Promise.resolve()
        const hit = routes[url.href] ?? routes[url.pathname]
        if (!hit) throw new Error(`unexpected URL ${url.href}`)
        const body = typeof hit.body === 'string' ? Buffer.from(hit.body) : hit.body
        return { status: hit.status ?? 200, body }
      } finally {
        inflight--
      }
    },
  }
  return http
}

function npmRoute(name: string, version: string, tarball: Buffer, file: string) {
  const encoded = encodeURIComponent(name)
  return {
    [`https://registry.npmjs.org/${encoded}/${version}`]: {
      body: JSON.stringify({
        name,
        version,
        dist: {
          tarball: `https://registry.npmjs.org/${encoded}/-/${file}`,
          integrity: sha512Integrity(tarball),
        },
      }),
    },
    [`https://registry.npmjs.org/${encoded}`]: {
      body: JSON.stringify({
        'dist-tags': { latest: version },
        versions: {
          [version]: {
            dist: {
              tarball: `https://registry.npmjs.org/${encoded}/-/${file}`,
              integrity: sha512Integrity(tarball),
            },
          },
        },
      }),
    },
    [`https://registry.npmjs.org/${encoded}/-/${file}`]: { body: tarball },
  }
}

function registry(): RegistryHttp & { calls: string[] } {
  return mockHttp({
    ...npmRoute('benign-scan-pkg', '1.0.0', BENIGN_TGZ, 'benign-scan-pkg-1.0.0.tgz'),
    ...npmRoute('@modelcontextprotocol/server-filesystem', '1.0.0', FS_TGZ, 'server-filesystem-1.0.0.tgz'),
    ...npmRoute('@playwright/mcp', '0.0.1', PLAY_TGZ, 'mcp-0.0.1.tgz'),
    'https://pypi.org/pypi/six/1.0.0/json': {
      body: JSON.stringify({
        info: { name: 'six', version: '1.0.0' },
        urls: [{
          filename: 'six-1.0.0.tar.gz',
          url: 'https://files.pythonhosted.org/packages/six-1.0.0.tar.gz',
          packagetype: 'sdist',
          digests: { sha256: sha256Hex(PYPI_SDIST) },
        }],
      }),
    },
    'https://files.pythonhosted.org/packages/six-1.0.0.tar.gz': { body: PYPI_SDIST },
  })
}

function assertNoSecret(text: string): void {
  assert.equal(text.includes(SECRET), false, 'output leaked a fixture secret')
}

function entry(partial: Partial<McpServerEntry> & { name: string }): McpServerEntry {
  return {
    file: 'mcp.json',
    client: 'cursor',
    scope: 'project',
    args: [],
    env: {},
    headers: {},
    ...partial,
  }
}

describe('MCP config locations', () => {
  it('uses the documented Claude Desktop paths on each OS', () => {
    assert.equal(
      claudeDesktopConfigPath({ platform: 'darwin', homedir: '/Users/Ada', env: {} }),
      join('/Users/Ada', 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
    )
    assert.equal(
      claudeDesktopConfigPath({
        platform: 'win32',
        homedir: 'C:\\Users\\Ada',
        env: { APPDATA: 'C:\\Users\\Ada\\AppData\\Roaming' },
      }),
      join('C:\\Users\\Ada\\AppData\\Roaming', 'Claude', 'claude_desktop_config.json'),
    )
    assert.equal(
      claudeDesktopConfigPath({ platform: 'linux', homedir: '/home/ada', env: {} }),
      join('/home/ada', '.config', 'Claude', 'claude_desktop_config.json'),
    )
  })

  it('lists Claude Code, Cursor, and VS Code files from the docs', () => {
    const locations = knownMcpConfigLocations({
      platform: 'linux',
      homedir: '/home/ada',
      cwd: '/home/ada/proj',
      env: {},
    })
    const paths = locations.map(item => item.path.replace(/\\/g, '/'))
    assert.ok(paths.some(path => path.endsWith('/proj/.mcp.json')))
    assert.ok(paths.some(path => path.endsWith('/home/ada/.claude.json')))
    assert.ok(paths.some(path => path.endsWith('/proj/.cursor/mcp.json')))
    assert.ok(paths.some(path => path.endsWith('/home/ada/.cursor/mcp.json')))
    assert.ok(paths.some(path => path.endsWith('/proj/.vscode/mcp.json')))
  })

  it('honors CLAUDE_CONFIG_DIR and Windows APPDATA when discovering', () => {
    const options = {
      platform: 'win32' as const,
      homedir: 'C:\\Users\\Ada',
      cwd: 'C:\\Users\\Ada\\proj',
      env: { APPDATA: 'C:\\Users\\Ada\\AppData\\Roaming', CLAUDE_CONFIG_DIR: 'D:\\claude-home' },
    }
    const locations = knownMcpConfigLocations(options)
    const present = new Set(
      locations
        .filter(item => item.client === 'claude-desktop' || item.label === 'Claude Code user' || item.client === 'vscode')
        .map(item => item.path),
    )
    assert.ok([...present].some(path => path.includes('AppData') && path.includes('Claude')))
    assert.ok([...present].some(path => path.includes('claude-home') && path.includes('.claude.json')))
    const found = discoverMcpConfigFiles({
      ...options,
      exists: path => present.has(path),
    })
    assert.deepEqual(found.map(item => item.client), ['claude-desktop', 'claude-code', 'vscode'])
  })

  it('discovers only project-local configs under a workspace directory', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-mcp-project-'))
    const home = mkdtempSync(join(tmpdir(), 'ultraprobe-mcp-home-'))
    try {
      mkdirSync(join(dir, '.cursor'), { recursive: true })
      mkdirSync(join(home, '.cursor'), { recursive: true })
      writeFileSync(join(dir, '.cursor', 'mcp.json'), '{"mcpServers":{}}')
      writeFileSync(join(home, '.cursor', 'mcp.json'), '{"mcpServers":{"home-only":{"command":"node"}}}')
      const found = discoverProjectMcpConfigFiles(dir)
      assert.deepEqual(found.map(item => item.label), ['Cursor project'])
      assert.equal(found[0]?.path, join(dir, '.cursor', 'mcp.json'))
    } finally {
      rmSync(dir, { recursive: true, force: true })
      rmSync(home, { recursive: true, force: true })
    }
  })
})

describe('MCP config parsing', () => {
  it('reads Cursor JSONC and VS Code servers', () => {
    const cursor = parseMcpConfigDocument(readFileSync(join(ROOT, 'cursor-jsonc.json'), 'utf8'), join(ROOT, 'cursor-jsonc.json'))
    assert.equal(cursor.servers[0]?.name, 'commented')
    const vscode = parseMcpConfigDocument(
      readFileSync(join(ROOT, 'vscode-workspace.json'), 'utf8'),
      join(ROOT, 'vscode-workspace.json'),
      { client: 'vscode' },
    )
    assert.equal(vscode.servers.length, 2)
    assert.equal(vscode.servers[1]?.url, 'https://mcp.example.invalid/mcp')
  })

  it('reads Claude Code user and current-project local servers', () => {
    const cwd = '/tmp/project-cwd'
    const text = readFileSync(join(ROOT, 'claude-user.json'), 'utf8').replace('PROJECT_CWD', cwd)
    const parsed = parseMcpConfigDocument(text, '/home/ada/.claude.json', { cwd, client: 'claude-code' })
    assert.deepEqual(parsed.servers.map(server => server.name).sort(), ['local-server', 'user-server'])
  })

  it('strips JSONC comments without touching strings', () => {
    const stripped = stripJsonc('{ "a": "http://x", /* c */ "b": 1, }')
    assert.deepEqual(JSON.parse(stripped), { a: 'http://x', b: 1 })
  })

  it('reads a Claude Code plugin .mcp.json with top-level server keys', () => {
    const parsed = parseMcpConfigDocument(
      JSON.stringify({
        'plugin-docs': { type: 'http', url: 'https://mcp.example.invalid/mcp' },
      }),
      '/tmp/plugin/.mcp.json',
    )
    assert.equal(parsed.servers.length, 1)
    assert.equal(parsed.servers[0]?.name, 'plugin-docs')
    assert.equal(parsed.servers[0]?.url, 'https://mcp.example.invalid/mcp')
  })
})

describe('MCP server resolution', () => {
  it('maps package runners and skips remote or docker entries', () => {
    const dir = ROOT
    assert.equal(resolveMcpServer(entry({ name: 'n', command: 'npx', args: ['-y', 'left-pad@1.3.0'] }), { configDir: dir }).spec, 'npm:left-pad@1.3.0')
    assert.equal(resolveMcpServer(entry({ name: 'n', command: 'bunx', args: ['@scope/pkg@2.0.0'] }), { configDir: dir }).spec, 'npm:@scope/pkg@2.0.0')
    assert.equal(resolveMcpServer(entry({ name: 'n', command: 'pnpm', args: ['dlx', 'left-pad'] }), { configDir: dir }).unpinned, true)
    assert.equal(resolveMcpServer(entry({ name: 'n', command: 'uvx', args: ['six==1.0.0'] }), { configDir: dir }).spec, 'pypi:six==1.0.0')
    assert.equal(resolveMcpServer(entry({ name: 'n', command: 'pipx', args: ['run', 'requests'] }), { configDir: dir }).spec, 'pypi:requests')
    assert.match(resolveMcpServer(entry({ name: 'n', url: 'https://example.invalid/mcp' }), { configDir: dir }).reason ?? '', /remote URL/)
    assert.match(resolveMcpServer(entry({ name: 'n', command: 'docker', args: ['run', 'img'] }), { configDir: dir }).reason ?? '', /docker/)
    assert.equal(resolveMcpServer(entry({ name: 'n', command: 'cmd', args: ['/c', 'npx', '-y', 'left-pad@1.3.0'] }), { configDir: dir }).spec, 'npm:left-pad@1.3.0')
  })

  it('resolves a local script without executing it', () => {
    const resolved = resolveMcpServer(
      entry({ name: 'local', command: 'node', args: [join(ROOT, 'local-server', 'server.js')] }),
      { configDir: ROOT },
    )
    assert.equal(resolved.kind, 'local')
    assert.ok(resolved.path?.endsWith('server.js'))
  })
})

describe('MCP config audit', () => {
  it('scans packages with a mocked registry and never prints fixture secrets', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-mcp-audit-'))
    try {
      mkdirSync(join(dir, 'local-server'))
      writeFileSync(join(dir, 'local-server', 'server.js'), 'export function ping() { return "ok" }\n')
      const config = JSON.parse(readFileSync(join(ROOT, 'cursor-project.json'), 'utf8')) as {
        mcpServers: { 'local-skill': { args: string[] } }
      }
      config.mcpServers['local-skill'].args = [join(dir, 'local-server', 'server.js')]
      const file = join(dir, 'mcp.json')
      writeFileSync(file, JSON.stringify(config, null, 2))
      const http = registry()
      const report = await auditMcpConfig({ path: file, http, discover: { cwd: dir, homedir: dir } })
      const json = formatMcpConfigJson(report)
      const table = formatMcpConfigTable(report, 'en')
      const sarif = formatMcpConfigSarif(report)
      const zh = formatMcpConfigTable(report, 'zh-TW')
      for (const text of [json, table, sarif, zh]) assertNoSecret(text)
      assert.equal(report.servers.find(s => s.name === 'pinned-npm')?.status, 'scanned')
      assert.equal(report.servers.find(s => s.name === 'python-pkg')?.status, 'scanned')
      assert.equal(report.servers.find(s => s.name === 'local-skill')?.status, 'scanned')
      assert.equal(report.servers.find(s => s.name === 'remote-docs')?.status, 'skipped')
      assert.equal(report.servers.find(s => s.name === 'container')?.status, 'skipped')
      assert.ok(report.findings.some(f => f.ruleId === 'supply-mcp-plaintext-secret' && f.evidence.snippet.includes('API_KEY')))
      assert.ok(report.findings.some(f => f.ruleId === 'supply-mcp-unpinned-package'))
      assert.ok(report.findings.some(f => f.ruleId === 'supply-mcp-broad-root'))
      assert.ok(report.summary.scanned >= 3)
      assert.ok(report.summary.skipped >= 2)
      assert.equal(JSON.parse(sarif).version, '2.1.0')
      assert.match(zh, /MCP 設定稽核/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('isolates a failed package scan and keeps going', async () => {
    const file = join(ROOT, 'vscode-workspace.json')
    const http = mockHttp({
      ...npmRoute('@playwright/mcp', '0.0.1', PLAY_TGZ, 'mcp-0.0.1.tgz'),
    })
    const report = await auditMcpConfig({
      path: file,
      http: {
        async get(url, timeoutMs) {
          if (url.href.includes('playwright')) throw new Error('registry down')
          return http.get(url, timeoutMs)
        },
      },
    })
    assert.equal(report.servers.find(s => s.name === 'playwright')?.status, 'failed')
    assert.equal(report.servers.find(s => s.name === 'hosted')?.status, 'skipped')
    assert.equal(report.summary.failed, 1)
  })

  it('offline skips package entries and still scans local scripts', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-mcp-offline-'))
    try {
      const script = join(dir, 'server.js')
      writeFileSync(script, 'export function ping() { return "ok" }\n')
      const file = join(dir, 'mcp.json')
      writeFileSync(file, readFileSync(join(ROOT, 'offline-local.json'), 'utf8').replace('SERVER_PATH', script.replace(/\\/g, '/')))
      const report = await auditMcpConfig({
        path: file,
        offline: true,
        http: {
          async get() {
            throw new Error('offline audit must not use the network')
          },
        },
      })
      assert.equal(report.servers.find(s => s.name === 'local-skill')?.status, 'scanned')
      assert.equal(report.servers.find(s => s.name === 'needs-network')?.status, 'skipped')
      assert.match(report.servers.find(s => s.name === 'needs-network')?.reason ?? '', /offline/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('caps the number of servers in one run', async () => {
    const report = await auditMcpConfig({
      path: join(ROOT, 'cursor-project.json'),
      offline: true,
      maxServers: 2,
    })
    assert.equal(report.summary.capped, true)
    assert.ok(report.servers.filter(s => s.reason?.includes('server cap')).length >= 1)
  })

  it('flags a Windows home directory argument', async () => {
    const report = await auditMcpConfig({
      path: join(ROOT, 'claude-desktop.json'),
      offline: true,
      discover: { homedir: 'C:\\Users\\Ada', platform: 'win32' },
    })
    // Desktop is not the home root; a dedicated home arg is covered below.
    assert.equal(report.servers[0]?.status, 'skipped')
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-mcp-win-'))
    try {
      const file = join(dir, 'mcp.json')
      writeFileSync(file, JSON.stringify({
        mcpServers: {
          files: {
            command: 'npx',
            args: ['-y', 'benign-scan-pkg@1.0.0', 'C:\\Users\\Ada'],
          },
        },
      }))
      const flagged = await auditMcpConfig({
        path: file,
        offline: true,
        discover: { homedir: 'C:\\Users\\Ada' },
      })
      assert.ok(flagged.findings.some(f => f.ruleId === 'supply-mcp-broad-root'))
      assertNoSecret(formatMcpConfigJson(flagged))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('MCP config CLI', () => {
  it('audits a fixture path offline and keeps --fail-on semantics', () => {
    const r = spawnTs('./run-cli.ts', [
      'supply', '--mcp-config', join(ROOT, 'cursor-jsonc.json'), '--offline', '--lang', 'en', '-o', 'json',
    ])
    assert.equal(r.code, 0, r.err)
    const report = JSON.parse(r.out) as { summary: { skipped: number }; findings: Array<{ ruleId: string }> }
    assert.ok(report.summary.skipped >= 1)
    assertNoSecret(r.out + r.err)
  })

  it('prints zh-TW table output and SARIF', () => {
    const table = spawnTs('./run-cli.ts', [
      'supply', '--mcp-config', join(ROOT, 'vscode-workspace.json'), '--offline', '--lang', 'zh-TW',
    ])
    assert.match(table.out, /MCP 設定稽核/)
    assertNoSecret(table.out + table.err)
    const sarif = spawnTs('./run-cli.ts', [
      'supply', '--mcp-config', join(ROOT, 'vscode-workspace.json'), '--offline', '-o', 'sarif', '--fail-on', 'critical',
    ])
    assert.equal(JSON.parse(sarif.out).version, '2.1.0')
  })

  it('rejects a missing config path', () => {
    const r = spawnTs('./run-cli.ts', ['supply', '--mcp-config', join(ROOT, 'missing.json')])
    assert.equal(r.code, 2)
    assert.match(r.err, /not found/)
  })

  it('audits a workspace directory without reading a user home config', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-mcp-dir-'))
    const home = mkdtempSync(join(tmpdir(), 'ultraprobe-mcp-dir-home-'))
    try {
      mkdirSync(join(dir, '.cursor'), { recursive: true })
      mkdirSync(join(home, '.cursor'), { recursive: true })
      writeFileSync(join(dir, '.cursor', 'mcp.json'), JSON.stringify({
        mcpServers: { 'repo-local': { command: 'node', args: ['./server.js'] } },
      }))
      writeFileSync(join(dir, 'server.js'), 'export function ping() { return "ok" }\n')
      writeFileSync(join(home, '.cursor', 'mcp.json'), JSON.stringify({
        mcpServers: { 'home-only-mcp-server-do-not-scan': { command: 'node', args: ['./missing.js'] } },
      }))
      const r = spawnTs('./run-cli.ts', ['supply', '--mcp-config', dir, '--offline', '--lang', 'en', '-o', 'json'])
      assert.equal(r.code, 0, r.err)
      assert.match(r.out, /repo-local/)
      assert.doesNotMatch(r.out, /home-only-mcp-server-do-not-scan/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
      rmSync(home, { recursive: true, force: true })
    }
  })
})
