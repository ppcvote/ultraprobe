/**
 * ultraprobe — classify one MCP server entry without executing its command.
 * npx / bunx / pnpm dlx become npm specs; uvx / pipx run become PyPI specs.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, resolve } from 'node:path'
import { parsePackageSpec } from './package-spec.js'
import type { McpServerEntry } from './mcp-config-parse.js'

export type McpResolveKind = 'npm' | 'pypi' | 'local' | 'skip'

export interface McpResolvedServer {
  kind: McpResolveKind
  spec?: string
  path?: string
  unpinned?: boolean
  reason?: string
}

const REMOTE_TYPES = new Set(['http', 'sse', 'ws', 'streamable-http', 'sdk'])
const CONTAINER_CMDS = new Set(['docker', 'podman', 'nerdctl', 'docker-compose', 'podman-compose'])
const NPX_VALUE_FLAGS = new Set([
  '--package', '-p', '--cache', '--userconfig', '--call', '-c', '--shell',
  '--node-options', '--script-shell',
])
const BUNX_VALUE_FLAGS = new Set(['--package', '-p'])
const PNPM_DLX_VALUE_FLAGS = new Set(['--package', '-p', '--shell-mode'])
const UVX_VALUE_FLAGS = new Set([
  '--from', '--with', '--python', '-p', '--index', '--default-index',
  '--find-links', '-f', '--extra-index-url',
])
const PIPX_VALUE_FLAGS = new Set(['--spec', '--python', '--index-url', '--pip-args'])
const INTERPRETERS = new Set([
  'node', 'nodejs', 'python', 'python3', 'py', 'deno', 'bun', 'ruby', 'perl', 'php',
])

export function commandBasename(token: string): string {
  const trimmed = token.replace(/^["']|["']$/g, '')
  const parts = trimmed.split(/[/\\]/)
  let name = parts[parts.length - 1] ?? trimmed
  name = name.replace(/\.(exe|cmd|bat|ps1)$/i, '')
  return name.toLowerCase()
}

function isFlag(token: string): boolean {
  return token.startsWith('-') && token !== '-'
}

function flagName(token: string): string {
  const eq = token.indexOf('=')
  return eq === -1 ? token : token.slice(0, eq)
}

function skipFlag(argv: string[], i: number, valueFlags: Set<string>): number {
  const token = argv[i]
  if (token.includes('=')) return i
  if (valueFlags.has(flagName(token)) && i + 1 < argv.length && !isFlag(argv[i + 1])) return i + 1
  return i
}

function looksLocalPath(token: string): boolean {
  if (!token || token.startsWith('-')) return false
  if (token === '.' || token === '..') return true
  if (token.startsWith('./') || token.startsWith('../') || token.startsWith('.\\') || token.startsWith('..\\')) return true
  if (token.startsWith('/') || token.startsWith('~/') || token.startsWith('~\\')) return true
  if (/^[A-Za-z]:[\\/]/.test(token)) return true
  if (token.startsWith('\\\\')) return true
  return false
}

function looksUrlOrVcs(token: string): boolean {
  if (token.includes('://')) return true
  if (/^(?:github|gitlab|bitbucket|gist):/i.test(token)) return true
  if (/^[a-z][a-z0-9+.-]*:/i.test(token) && !token.startsWith('@') && !/^[A-Za-z]:[\\/]/.test(token)) return true
  return false
}

function expandHome(token: string, home: string): string {
  if (token === '~') return home
  if (token.startsWith('~/') || token.startsWith('~\\')) return resolve(home, token.slice(2))
  return token
}

function npmSpecFromToken(token: string): { spec: string; unpinned: boolean } | null {
  if (looksLocalPath(token) || looksUrlOrVcs(token)) return null
  let name = token
  let version: string | undefined
  if (token.startsWith('@')) {
    const at = token.indexOf('@', 1)
    if (at !== -1) {
      name = token.slice(0, at)
      version = token.slice(at + 1)
    }
  } else {
    const at = token.lastIndexOf('@')
    if (at > 0) {
      name = token.slice(0, at)
      version = token.slice(at + 1)
    }
  }
  const unpinned = version === undefined || version === '' || /^(?:latest|next|beta|canary|\*|x)$/i.test(version)
  try {
    if (version && !unpinned) {
      const parsed = parsePackageSpec(`npm:${name}@${version}`)
      return { spec: `npm:${parsed.name}@${parsed.version}`, unpinned: false }
    }
    const parsed = parsePackageSpec(`npm:${name}`)
    return { spec: `npm:${parsed.name}`, unpinned: true }
  } catch {
    return null
  }
}

function pypiSpecFromToken(token: string): { spec: string; unpinned: boolean } | null {
  if (looksLocalPath(token) || looksUrlOrVcs(token)) return null
  const cleaned = token.replace(/\[.*\]$/, '')
  const pinned = /^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9._+-]+)$/.exec(cleaned)
  if (pinned) {
    try {
      const parsed = parsePackageSpec(`pypi:${pinned[1]}==${pinned[2]}`)
      return { spec: `pypi:${parsed.name}==${parsed.version}`, unpinned: false }
    } catch {
      return null
    }
  }
  const nameOnly = /^([A-Za-z0-9][A-Za-z0-9._-]*)$/.exec(cleaned)
  if (!nameOnly) return null
  try {
    const parsed = parsePackageSpec(`pypi:${nameOnly[1]}`)
    return { spec: `pypi:${parsed.name}`, unpinned: true }
  } catch {
    return null
  }
}

function firstPositional(argv: string[], start: number, valueFlags: Set<string>): { token: string; index: number } | null {
  for (let i = start; i < argv.length; i++) {
    const token = argv[i]
    if (token === '--') {
      const next = argv[i + 1]
      return next ? { token: next, index: i + 1 } : null
    }
    if (isFlag(token)) {
      i = skipFlag(argv, i, valueFlags)
      continue
    }
    return { token, index: i }
  }
  return null
}

function packageFlag(argv: string[], names: Set<string>): string | undefined {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]
    const name = flagName(token)
    if (!names.has(name)) continue
    if (token.includes('=')) return token.slice(token.indexOf('=') + 1)
    if (i + 1 < argv.length) return argv[i + 1]
  }
  return undefined
}

function existingPath(token: string, baseDir: string, home: string): string | null {
  const expanded = expandHome(token, home)
  const abs = isAbsolute(expanded) || /^[A-Za-z]:[\\/]/.test(expanded)
    ? resolve(expanded)
    : resolve(baseDir, expanded)
  try {
    if (existsSync(abs)) return abs
  } catch {
    return null
  }
  return null
}

function localTarget(token: string, baseDir: string, home: string): McpResolvedServer | null {
  const found = existingPath(token, baseDir, home)
  if (!found) {
    if (looksLocalPath(token)) {
      return { kind: 'skip', reason: `local path not found: ${token}` }
    }
    return null
  }
  try {
    const st = statSync(found)
    if (st.isDirectory()) return { kind: 'local', path: found }
    if (st.isFile()) return { kind: 'local', path: found }
  } catch {
    return { kind: 'skip', reason: `local path not readable: ${token}` }
  }
  return null
}

function resolveNpxLike(
  argv: string[],
  valueFlags: Set<string>,
  baseDir: string,
  home: string,
): McpResolvedServer {
  const flagged = packageFlag(argv, new Set(['--package', '-p']))
  const positional = firstPositional(argv, 0, valueFlags)
  const token = flagged ?? positional?.token
  if (!token) return { kind: 'skip', reason: 'package runner has no package spec' }
  const local = localTarget(token, baseDir, home)
  if (local) return local
  const npm = npmSpecFromToken(token)
  if (npm) return { kind: 'npm', spec: npm.spec, unpinned: npm.unpinned }
  return { kind: 'skip', reason: `cannot resolve package runner spec` }
}

function resolveUvx(argv: string[], baseDir: string, home: string): McpResolvedServer {
  const from = packageFlag(argv, new Set(['--from']))
  const positional = firstPositional(argv, 0, UVX_VALUE_FLAGS)
  const token = from ?? positional?.token
  if (!token) return { kind: 'skip', reason: 'uvx has no package spec' }
  const local = localTarget(token, baseDir, home)
  if (local) return local
  const pypi = pypiSpecFromToken(token)
  if (pypi) return { kind: 'pypi', spec: pypi.spec, unpinned: pypi.unpinned }
  return { kind: 'skip', reason: 'cannot resolve uvx package spec' }
}

function resolvePipx(argv: string[]): McpResolvedServer {
  if (argv[0] !== 'run') return { kind: 'skip', reason: 'pipx command is not pipx run' }
  const specFlag = packageFlag(argv, new Set(['--spec']))
  const positional = firstPositional(argv.slice(1), 0, PIPX_VALUE_FLAGS)
  const token = specFlag ?? positional?.token
  if (!token) return { kind: 'skip', reason: 'pipx run has no package spec' }
  const pypi = pypiSpecFromToken(token)
  if (pypi) return { kind: 'pypi', spec: pypi.spec, unpinned: pypi.unpinned }
  return { kind: 'skip', reason: 'cannot resolve pipx package spec' }
}

function resolveInterpreter(argv: string[], baseDir: string, home: string): McpResolvedServer {
  for (const token of argv) {
    if (token === '--') continue
    if (isFlag(token)) continue
    const local = localTarget(token, baseDir, home)
    if (local?.kind === 'local') {
      try {
        if (statSync(local.path!).isFile()) {
          const dir = dirname(local.path!)
          if (existsSync(dir)) return { kind: 'local', path: local.path }
        }
      } catch {
        // Fall through to the file path.
      }
      return local
    }
    if (local) return local
  }
  return { kind: 'skip', reason: 'local command has no scannable folder or script' }
}

/** Classify a server entry. Never spawns the configured command. */
export function resolveMcpServer(
  entry: McpServerEntry,
  options: { configDir: string; homedir?: string } ,
): McpResolvedServer {
  const home = options.homedir ?? homedir()
  const type = (entry.type ?? '').toLowerCase()
  if (entry.url || REMOTE_TYPES.has(type)) {
    return { kind: 'skip', reason: 'remote URL servers are not scanned' }
  }
  if (!entry.command) {
    return { kind: 'skip', reason: 'server entry has no command or url' }
  }

  const cmd = commandBasename(entry.command)
  const args = entry.args
  const baseDir = entry.cwd
    ? (existingPath(entry.cwd, options.configDir, home) ?? options.configDir)
    : options.configDir

  if (CONTAINER_CMDS.has(cmd) || args.some(arg => CONTAINER_CMDS.has(commandBasename(arg)))) {
    return { kind: 'skip', reason: 'docker and other container servers are not scanned' }
  }

  if ((cmd === 'cmd' || cmd === 'cmd.exe') && args[0] && /^\/c$/i.test(args[0]) && args[1]) {
    return resolveMcpServer({ ...entry, command: args[1], args: args.slice(2) }, options)
  }

  if (cmd === 'npx' || cmd === 'bunx') {
    return resolveNpxLike(args, cmd === 'npx' ? NPX_VALUE_FLAGS : BUNX_VALUE_FLAGS, baseDir, home)
  }
  if (cmd === 'bun' && args[0] === 'x') {
    return resolveNpxLike(args.slice(1), BUNX_VALUE_FLAGS, baseDir, home)
  }
  if (cmd === 'pnpm' && (args[0] === 'dlx' || args[0] === 'pnpx')) {
    return resolveNpxLike(args.slice(1), PNPM_DLX_VALUE_FLAGS, baseDir, home)
  }
  if (cmd === 'pnpx') {
    return resolveNpxLike(args, PNPM_DLX_VALUE_FLAGS, baseDir, home)
  }
  if (cmd === 'uvx') return resolveUvx(args, baseDir, home)
  if (cmd === 'uv' && args[0] === 'tool' && args[1] === 'run') {
    return resolveUvx(args.slice(2), baseDir, home)
  }
  if (cmd === 'pipx') return resolvePipx(args)

  const commandPath = localTarget(entry.command, baseDir, home)
  if (commandPath) {
    if (commandPath.kind === 'local' && commandPath.path) {
      try {
        if (statSync(commandPath.path).isFile() && INTERPRETERS.has(commandBasename(commandPath.path))) {
          return resolveInterpreter(args, baseDir, home)
        }
      } catch {
        // Use the resolved path.
      }
    }
    return commandPath
  }

  if (INTERPRETERS.has(cmd)) return resolveInterpreter(args, baseDir, home)

  if (looksLocalPath(entry.command)) {
    return { kind: 'skip', reason: `local path not found: ${entry.command}` }
  }

  return { kind: 'skip', reason: `command ${basename(cmd)} is not a package runner or local path` }
}

export function isUnpinnedNpmVersion(version: string | undefined): boolean {
  return version === undefined || version === '' || /^(?:latest|next|beta|canary|\*|x)$/i.test(version)
}
