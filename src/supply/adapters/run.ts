/**
 * Locate and run an optional external scanner. No network of our own.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { spawnSync } from 'node:child_process'
import { accessSync, constants } from 'node:fs'
import { delimiter, join } from 'node:path'

export interface CommandResult {
  code: number | null
  stdout: string
  stderr: string
  timedOut: boolean
}

export type CommandRunner = (command: string, args: string[], env?: NodeJS.ProcessEnv) => CommandResult

export function which(command: string, pathEnv = process.env.PATH ?? ''): string | null {
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue
    const candidate = join(dir, command)
    try {
      accessSync(candidate, constants.X_OK)
      return candidate
    } catch {
      // try the next PATH entry
    }
  }
  return null
}

export const spawnRunner: CommandRunner = (command, args, env) => {
  const result = spawnSync(command, args, {
    encoding: 'utf8',
    timeout: 60_000,
    env: env ?? process.env,
    maxBuffer: 8 * 1024 * 1024,
  })
  return {
    code: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    timedOut: result.error !== undefined && (result.error as NodeJS.ErrnoException).code === 'ETIMEDOUT',
  }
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
