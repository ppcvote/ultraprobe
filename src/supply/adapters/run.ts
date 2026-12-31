/**
 * Locate and run an optional external scanner. No network of our own.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { spawnSync } from 'node:child_process'
import { accessSync, constants, existsSync, readFileSync } from 'node:fs'
import { delimiter, dirname, extname, isAbsolute, join, resolve } from 'node:path'

export interface CommandResult {
  code: number | null
  stdout: string
  stderr: string
  timedOut: boolean
}

export type CommandRunner = (command: string, args: string[], env?: NodeJS.ProcessEnv) => CommandResult

function commandCandidates(command: string): string[] {
  if (process.platform !== 'win32' || extname(command)) return [command]
  const extras = (process.env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD')
    .split(';')
    .map(ext => ext.trim())
    .filter(Boolean)
    .map(ext => command + ext)
  // Bare name first: tests drop extensionless shims on PATH.
  return [command, ...extras]
}

export function which(command: string, pathEnv = process.env.PATH ?? ''): string | null {
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue
    for (const name of commandCandidates(command)) {
      const candidate = join(dir, name)
      try {
        accessSync(candidate, constants.X_OK)
        return candidate
      } catch {
        // try the next PATHEXT entry, then the next PATH directory
      }
    }
  }
  return null
}

/**
 * Quote one argument for a `cmd.exe /c` line that launches a .cmd/.bat file.
 * `%` cannot be escaped with `%%` (batch-only) or `^%` (fails inside quotes).
 * Replacing each `%` with `%%cd:~,%` breaks `%VAR%` expansion on the command line.
 * The argument is then quoted so `&`, `|`, and `>` stay literal. Carets are not
 * used: a .cmd file would receive them as part of the argument.
 */
export function escapeCmdArg(arg: string): string {
  if (/[\0\r\n]/.test(arg)) throw new Error('scanner argument contains a forbidden character')
  let escaped = arg.replace(/%/g, '%%cd:~,%')
  escaped = escaped.replace(/(\\*)"/g, '$1$1""')
  escaped = escaped.replace(/(\\+)$/g, '$1$1')
  return `"${escaped}"`
}

/** If this .cmd/.bat is an npm-style shim, return the JS entry it launches. */
export function resolveNpmShim(shimPath: string): string | null {
  let text: string
  try {
    text = readFileSync(shimPath, 'utf8')
  } catch {
    return null
  }
  const dir = dirname(resolve(shimPath))
  const found: string[] = []
  for (const match of text.matchAll(/"([^"]+\.(?:mjs|cjs|js))"/gi)) found.push(match[1])
  for (const match of text.matchAll(/(?:%~dp0[\\/])([^\s"']+\.(?:mjs|cjs|js))/gi)) found.push(match[1])
  for (const raw of found) {
    // Only treat npm-style shims as node scripts. A random .cmd that happens
    // to mention a .js file still has to go through cmd.exe.
    if (!/node_modules/i.test(raw) && !/node_modules/i.test(text)) continue
    const expanded = raw.replace(/%~dp0/gi, `${dir}\\`).replace(/%dp0%/gi, `${dir}\\`)
    const abs = isAbsolute(expanded) ? expanded : resolve(dir, expanded)
    if (existsSync(abs)) return abs
  }
  return null
}

function spawnOptions(env?: NodeJS.ProcessEnv) {
  return {
    encoding: 'utf8' as const,
    timeout: 60_000,
    env: env ?? process.env,
    maxBuffer: 8 * 1024 * 1024,
    shell: false,
  }
}

function resultOf(result: ReturnType<typeof spawnSync>): CommandResult {
  return {
    code: result.status,
    stdout: typeof result.stdout === 'string' ? result.stdout : '',
    stderr: typeof result.stderr === 'string' ? result.stderr : '',
    timedOut: result.error !== undefined && (result.error as NodeJS.ErrnoException).code === 'ETIMEDOUT',
  }
}

export const spawnRunner: CommandRunner = (command, args, env) => {
  if (process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(command)) {
    const script = resolveNpmShim(command)
    if (script) {
      return resultOf(spawnSync(process.execPath, [script, ...args], spawnOptions(env)))
    }
    // Node cannot CreateProcess a .cmd/.bat file. Invoke cmd.exe with escaped
    // arguments and shell:false so scan paths cannot inject extra commands.
    const line = [command, ...args].map(escapeCmdArg).join(' ')
    return resultOf(spawnSync(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', `"${line}"`], {
      ...spawnOptions(env),
      windowsVerbatimArguments: true,
    }))
  }
  return resultOf(spawnSync(command, args, spawnOptions(env)))
}

export function parseJson(text: string): unknown {
  const trimmed = text.trim()
  if (!trimmed) throw new Error('empty output')
  const start = trimmed.indexOf('{')
  const startArr = trimmed.indexOf('[')
  const from = start === -1 ? startArr : startArr === -1 ? start : Math.min(start, startArr)
  if (from === -1) throw new Error('no JSON in output')
  return JSON.parse(trimmed.slice(from))
}
