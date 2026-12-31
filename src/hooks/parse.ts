/**
 * ultraprobe hooks — tokenize a shell command without invoking a shell.
 * Unclosed quotes, a trailing escape, or other unparseable input returns null
 * so the hook can pass the command through.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export type ShellKind = 'bash' | 'cmd' | 'powershell'

export interface ParsedCommand {
  argv: string[]
}

const BASH_OPS = new Set(['&&', '||', ';', '|', '&', '\n'])
const CMD_OPS = new Set(['&&', '||', '&', '|'])
const PS_OPS = new Set(['&&', '||', ';', '|'])

function isSpace(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\r'
}

/**
 * Split a command line into argv lists, one per pipeline/list segment.
 * Returns null when the text cannot be parsed safely.
 */
export function parseCommandLine(command: string, shell: ShellKind): ParsedCommand[] | null {
  if (typeof command !== 'string') return null
  if (command.length > 100_000) return null
  try {
    if (shell === 'cmd') return parseCmd(command)
    if (shell === 'powershell') return parsePowerShell(command)
    return parseBash(command)
  } catch {
    return null
  }
}

function parseBash(input: string): ParsedCommand[] | null {
  const commands: ParsedCommand[] = []
  let argv: string[] = []
  let current = ''
  let i = 0
  let quote: '"' | "'" | null = null
  let escaped = false
  let sawToken = false

  const flushToken = () => {
    if (sawToken) {
      argv.push(current)
      current = ''
      sawToken = false
    }
  }
  const flushCommand = () => {
    flushToken()
    if (argv.length > 0) commands.push({ argv })
    argv = []
  }

  while (i < input.length) {
    const ch = input[i]
    if (escaped) {
      current += ch
      sawToken = true
      escaped = false
      i++
      continue
    }
    if (quote === "'") {
      if (ch === "'") quote = null
      else {
        current += ch
        sawToken = true
      }
      i++
      continue
    }
    if (quote === '"') {
      if (ch === '\\') {
        const next = input[i + 1]
        if (next === undefined) return null
        if (next === '"' || next === '\\' || next === '$' || next === '`' || next === '\n') {
          current += next === '\n' ? '' : next
          sawToken = true
          i += 2
          continue
        }
        current += ch
        sawToken = true
        i++
        continue
      }
      if (ch === '"') {
        quote = null
        sawToken = true
        i++
        continue
      }
      current += ch
      sawToken = true
      i++
      continue
    }
    if (ch === '\\') {
      if (i + 1 >= input.length) return null
      escaped = true
      i++
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      sawToken = true
      i++
      continue
    }
    if (isSpace(ch)) {
      flushToken()
      i++
      continue
    }
    if (ch === '#' && !sawToken) {
      while (i < input.length && input[i] !== '\n') i++
      continue
    }
    const two = input.slice(i, i + 2)
    if (BASH_OPS.has(two) || BASH_OPS.has(ch)) {
      flushCommand()
      i += BASH_OPS.has(two) ? 2 : 1
      continue
    }
    current += ch
    sawToken = true
    i++
  }
  if (escaped || quote) return null
  flushCommand()
  return commands
}

function parseCmd(input: string): ParsedCommand[] | null {
  const commands: ParsedCommand[] = []
  let argv: string[] = []
  let current = ''
  let i = 0
  let quote = false
  let sawToken = false

  const flushToken = () => {
    if (sawToken) {
      argv.push(current)
      current = ''
      sawToken = false
    }
  }
  const flushCommand = () => {
    flushToken()
    if (argv.length > 0) commands.push({ argv })
    argv = []
  }

  while (i < input.length) {
    const ch = input[i]
    if (ch === '^' && !quote) {
      const next = input[i + 1]
      if (next === undefined) return null
      current += next
      sawToken = true
      i += 2
      continue
    }
    if (ch === '"') {
      quote = !quote
      sawToken = true
      i++
      continue
    }
    if (!quote && isSpace(ch)) {
      flushToken()
      i++
      continue
    }
    const two = input.slice(i, i + 2)
    if (!quote && (CMD_OPS.has(two) || CMD_OPS.has(ch))) {
      flushCommand()
      i += CMD_OPS.has(two) ? 2 : 1
      continue
    }
    current += ch
    sawToken = true
    i++
  }
  if (quote) return null
  flushCommand()
  return commands
}

function parsePowerShell(input: string): ParsedCommand[] | null {
  const commands: ParsedCommand[] = []
  let argv: string[] = []
  let current = ''
  let i = 0
  let quote: '"' | "'" | null = null
  let sawToken = false

  const flushToken = () => {
    if (sawToken) {
      argv.push(current)
      current = ''
      sawToken = false
    }
  }
  const flushCommand = () => {
    flushToken()
    if (argv.length > 0) commands.push({ argv })
    argv = []
  }

  while (i < input.length) {
    const ch = input[i]
    if (ch === '`' && quote !== "'") {
      const next = input[i + 1]
      if (next === undefined) return null
      current += next
      sawToken = true
      i += 2
      continue
    }
    if (quote === "'") {
      if (ch === "'" && input[i + 1] === "'") {
        current += "'"
        sawToken = true
        i += 2
        continue
      }
      if (ch === "'") quote = null
      else {
        current += ch
        sawToken = true
      }
      i++
      continue
    }
    if (quote === '"') {
      if (ch === '"') {
        quote = null
        sawToken = true
        i++
        continue
      }
      current += ch
      sawToken = true
      i++
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      sawToken = true
      i++
      continue
    }
    if (isSpace(ch)) {
      flushToken()
      i++
      continue
    }
    if (ch === '#' && !sawToken) {
      while (i < input.length && input[i] !== '\n') i++
      continue
    }
    const two = input.slice(i, i + 2)
    if (PS_OPS.has(two) || PS_OPS.has(ch)) {
      flushCommand()
      i += PS_OPS.has(two) ? 2 : 1
      continue
    }
    current += ch
    sawToken = true
    i++
  }
  if (quote) return null
  flushCommand()
  return commands
}

/** Infer a parser from the Claude Code / Cursor tool name. */
export function shellForTool(toolName: string | undefined): ShellKind {
  const name = (toolName ?? '').toLowerCase()
  if (name === 'powershell') return 'powershell'
  if (name === 'cmd' || name === 'cmd.exe') return 'cmd'
  return 'bash'
}
