/**
 * ultraprobe hooks — find registry package names in install commands.
 * Local paths, VCS URLs, and requirement files are skipped.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { parsePackageSpec } from '../supply/package-spec.js'
import { parseCommandLine, type ShellKind } from './parse.js'

export interface PackageTarget {
  spec: string
  ecosystem: 'npm' | 'pypi'
  name: string
}

const NPM_INSTALL = new Set(['install', 'i', 'add'])
const NPM_VALUE_FLAGS = new Set([
  '--prefix', '--workspace', '-w', '--omit', '--include', '--install-strategy',
  '--cache', '--registry', '--userconfig', '--globalconfig', '--tag',
  '--cpu', '--os', '--libc',
])
const NPM_GLOBAL_VALUE_FLAGS = new Set([
  '--prefix', '--workspace', '-w', '--cache', '--registry', '--userconfig', '--globalconfig',
])
const COMMAND_WRAPPERS = new Set(['sudo', 'command', 'time', 'nice', 'nohup', 'env', 'builtin'])
const PNPM_VALUE_FLAGS = new Set([
  '--dir', '-C', '--filter', '-F', '--workspace-concurrency', '--store-dir',
  '--virtual-store-dir', '--package-import-method', '--reporter',
])
const YARN_VALUE_FLAGS = new Set(['--cwd', '--mutex', '--cache-folder', '--modules-folder'])
const PIP_VALUE_FLAGS = new Set([
  '-r', '--requirement', '-c', '--constraint', '-e', '--editable',
  '-i', '--index-url', '--extra-index-url', '-f', '--find-links',
  '-t', '--target', '--prefix', '--root', '--src', '--upgrade-strategy',
  '--python-version', '--platform', '--implementation', '--abi',
  '--progress-bar', '--timeout', '--retries', '--trusted-host',
  '--cert', '--client-cert', '--cache-dir', '--log', '--proxy',
  '--exists-action', '--report', '--config-settings', '-C',
  '--global-option', '--hash', '--no-binary', '--only-binary',
  '--python',
])
const UV_VALUE_FLAGS = new Set([
  '--python', '-p', '--index', '--default-index', '--find-links', '-f',
  '--extra-index-url', '--directory', '--project', '--package',
])

function basenameCmd(token: string): string {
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

function looksLocalOrUrl(token: string): boolean {
  if (token === '.' || token === '..') return true
  if (token.startsWith('./') || token.startsWith('../') || token.startsWith('.\\') || token.startsWith('..\\')) return true
  if (token.startsWith('/') || /^[A-Za-z]:[\\/]/.test(token)) return true
  if (/^[a-z][a-z0-9+.-]*:/i.test(token) && !token.startsWith('@')) return true
  if (token.includes('://')) return true
  if (/\.(whl|tar\.gz|tgz|zip)$/i.test(token)) return true
  return false
}

function npmTarget(token: string): PackageTarget | null {
  if (looksLocalOrUrl(token)) return null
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
  const spec = version ? `npm:${name}@${version}` : `npm:${name}`
  try {
    const parsed = parsePackageSpec(spec)
    return { spec: parsed.version ? `npm:${parsed.name}@${parsed.version}` : `npm:${parsed.name}`, ecosystem: 'npm', name: parsed.name }
  } catch {
    try {
      const parsed = parsePackageSpec(`npm:${name}`)
      return { spec: `npm:${parsed.name}`, ecosystem: 'npm', name: parsed.name }
    } catch {
      return null
    }
  }
}

function pypiTarget(token: string): PackageTarget | null {
  if (looksLocalOrUrl(token)) return null
  const cleaned = token.replace(/\[[^\]]*\]/g, '')
  const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:==([A-Za-z0-9._+-]+))?/.exec(cleaned)
  if (!match) return null
  const spec = match[2] ? `pypi:${match[1]}==${match[2]}` : `pypi:${match[1]}`
  try {
    const parsed = parsePackageSpec(spec)
    return { spec: parsed.version ? `pypi:${parsed.name}==${parsed.version}` : `pypi:${parsed.name}`, ecosystem: 'pypi', name: parsed.name }
  } catch {
    return null
  }
}

function collectPackages(
  argv: string[],
  start: number,
  valueFlags: Set<string>,
  toTarget: (token: string) => PackageTarget | null,
  skipRequirementFiles: boolean,
): PackageTarget[] {
  const out: PackageTarget[] = []
  for (let i = start; i < argv.length; i++) {
    const token = argv[i]
    if (token === '--') {
      for (let j = i + 1; j < argv.length; j++) {
        const hit = toTarget(argv[j])
        if (hit) out.push(hit)
      }
      break
    }
    if (isFlag(token)) {
      const name = flagName(token)
      if (skipRequirementFiles && (name === '-r' || name === '--requirement' || name === '-c' || name === '--constraint')) {
        i = skipFlag(argv, i, valueFlags)
        continue
      }
      i = skipFlag(argv, i, valueFlags)
      continue
    }
    const hit = toTarget(token)
    if (hit) out.push(hit)
  }
  return out
}

function targetsFromArgv(argv: string[]): PackageTarget[] {
  if (argv.length === 0) return []
  let i = 0
  if (argv[i] === '&') i++
  // Skip env assignments: FOO=bar npm install x
  while (i < argv.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[i])) i++
  while (i < argv.length && COMMAND_WRAPPERS.has(basenameCmd(argv[i]))) {
    const wrapper = basenameCmd(argv[i])
    i++
    if (wrapper === 'sudo') {
      while (i < argv.length && isFlag(argv[i])) {
        const flag = flagName(argv[i])
        i++
        if ((flag === '-u' || flag === '--user' || flag === '-g' || flag === '--group') && i < argv.length && !isFlag(argv[i])) i++
      }
    } else if (wrapper === 'env') {
      while (i < argv.length && (isFlag(argv[i]) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[i]))) i++
    }
  }
  while (i < argv.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[i])) i++
  if (i >= argv.length) return []

  // python -m pip install / py -m pip install
  const head = basenameCmd(argv[i])
  if ((head === 'python' || head === 'python3' || head === 'py') && argv[i + 1] === '-m' && basenameCmd(argv[i + 2] ?? '') === 'pip') {
    i += 2
  }

  const cmd = basenameCmd(argv[i])
  const rest = argv.slice(i + 1)
  if (rest.length === 0) return []

  if (cmd === 'npm') {
    let subIdx = 0
    while (subIdx < rest.length && isFlag(rest[subIdx])) {
      subIdx = skipFlag(rest, subIdx, NPM_GLOBAL_VALUE_FLAGS) + 1
    }
    const sub = rest[subIdx]
    if (!sub || !NPM_INSTALL.has(sub)) return []
    return collectPackages(rest, subIdx + 1, NPM_VALUE_FLAGS, npmTarget, false)
  }
  if (cmd === 'pnpm') {
    if (rest[0] !== 'add') return []
    return collectPackages(rest, 1, PNPM_VALUE_FLAGS, npmTarget, false)
  }
  if (cmd === 'yarn') {
    if (rest[0] !== 'add') return []
    return collectPackages(rest, 1, YARN_VALUE_FLAGS, npmTarget, false)
  }
  if (cmd === 'pip' || cmd === 'pip3') {
    if (rest[0] !== 'install') return []
    return collectPackages(rest, 1, PIP_VALUE_FLAGS, pypiTarget, true)
  }
  if (cmd === 'uv') {
    if (rest[0] === 'add') return collectPackages(rest, 1, UV_VALUE_FLAGS, pypiTarget, true)
    if (rest[0] === 'pip' && rest[1] === 'install') return collectPackages(rest, 2, PIP_VALUE_FLAGS, pypiTarget, true)
    return []
  }
  return []
}

/**
 * Parse `command` and return registry packages named by install/add.
 * Unparseable input returns an empty list (pass-through).
 */
export function detectPackageInstalls(command: string, shell: ShellKind = 'bash'): PackageTarget[] {
  const parsed = parseCommandLine(command, shell)
  if (!parsed) return []
  const seen = new Set<string>()
  const out: PackageTarget[] = []
  for (const part of parsed) {
    for (const target of targetsFromArgv(part.argv)) {
      if (seen.has(target.spec)) continue
      seen.add(target.spec)
      out.push(target)
    }
  }
  return out
}
