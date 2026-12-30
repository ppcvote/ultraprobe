/**
 * ultraprobe guard — CLI subcommands.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { parseArgs } from 'node:util'
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { loadPolicy, defaultAuditLog } from './policy.js'
import { hookMain } from './hook.js'
import { runMcpProxy } from './mcp.js'
import { formatInstall, writeInstall } from './install.js'
import { formatAuditSummary, readAudit } from './audit.js'
import type { GuardAgent, GuardMode } from './types.js'

const HELP = `ultraprobe guard — runtime defense for AI coding agents

USAGE
  ultraprobe guard hook     [--agent claude|codex] [--mode alert|enforce] [--policy path] [--log path]
  ultraprobe guard install  [--agent claude|codex] [--mode alert|enforce] [--write] [--project]
  ultraprobe guard mcp      [--mode alert|enforce] [--policy path] -- <server command>
  ultraprobe guard log      [--log path] [--json]
  ultraprobe guard help

Default mode is alert: findings are logged and surfaced, actions still run.
Pass --mode enforce to deny UltraProbe high-confidence rules and stable ATR hits.
ATR test-maturity hits ask for confirmation instead of being silently allowed.
Codex maps ask to deny; set policy codexAsk: warn to warn instead.
`

export async function runGuard(argv: string[]): Promise<void> {
  const sub = argv[0]
  const rest = argv.slice(1)
  switch (sub) {
    case 'hook':
      await runHookCmd(rest)
      return
    case 'install':
      runInstallCmd(rest)
      return
    case 'mcp':
      await runMcpCmd(rest)
      return
    case 'log':
      runLogCmd(rest)
      return
    case 'help':
    case '--help':
    case '-h':
    case undefined:
      process.stdout.write(HELP)
      return
    default:
      process.stderr.write(`Unknown guard command: ${sub}\n${HELP}`)
      process.exit(2)
  }
}

function parseMode(value: unknown): GuardMode | undefined {
  if (value === undefined) return undefined
  if (value === 'alert' || value === 'enforce') return value
  throw new Error(`Invalid --mode ${JSON.stringify(value)}: expected alert or enforce.`)
}

function parseAgent(value: unknown): GuardAgent | undefined {
  if (value === undefined) return undefined
  if (value === 'claude' || value === 'codex' || value === 'auto') return value
  throw new Error(`Invalid --agent ${JSON.stringify(value)}: expected claude, codex, or auto.`)
}

async function runHookCmd(argv: string[]): Promise<void> {
  const options = {
    agent: { type: 'string' },
    mode: { type: 'string' },
    policy: { type: 'string' },
    log: { type: 'string' },
    'no-atr': { type: 'boolean' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  const stdin = readFileSync(0, 'utf8')
  await hookMain(stdin, {
    agent: parseAgent(values.agent),
    mode: parseMode(values.mode),
    policyPath: values.policy as string | undefined,
    logPath: values.log as string | undefined,
    atr: values['no-atr'] ? false : undefined,
  })
}

function runInstallCmd(argv: string[]): void {
  const options = {
    agent: { type: 'string' },
    mode: { type: 'string' },
    write: { type: 'boolean' },
    project: { type: 'boolean' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  const opts = {
    agent: parseAgent(values.agent) ?? 'auto',
    mode: parseMode(values.mode) ?? 'alert',
    write: Boolean(values.write),
    project: Boolean(values.project),
  }
  process.stdout.write(formatInstall(opts))
  if (opts.write) {
    const written = writeInstall(opts)
    process.stdout.write(`Wrote:\n${written.map(p => `  ${p}`).join('\n')}\n`)
  }
}

async function runMcpCmd(argv: string[]): Promise<void> {
  const split = argv.indexOf('--')
  const flagArgs = split === -1 ? argv : argv.slice(0, split)
  const cmdArgs = split === -1 ? argv.filter(a => !a.startsWith('-')) : argv.slice(split + 1)
  const options = {
    mode: { type: 'string' },
    policy: { type: 'string' },
    log: { type: 'string' },
    'no-atr': { type: 'boolean' },
  } as const
  const { values, positionals } = parseArgs({ args: flagArgs, options, allowPositionals: true, strict: false })
  rejectUnknown(values, options)
  const command = cmdArgs[0] ?? positionals[0]
  const args = cmdArgs.length > 0 ? cmdArgs.slice(1) : positionals.slice(1)
  if (!command) throw new Error('ultraprobe guard mcp needs a server command after --')
  const code = await runMcpProxy({
    command,
    args,
    mode: parseMode(values.mode),
    policyPath: values.policy as string | undefined,
    logPath: values.log as string | undefined,
    atr: values['no-atr'] ? false : undefined,
  })
  process.exit(code)
}

function runLogCmd(argv: string[]): void {
  const options = {
    log: { type: 'string' },
    json: { type: 'boolean' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  rejectUnknown(values, options)
  const policy = loadPolicy()
  const path = (values.log as string | undefined) ?? policy.auditLog ?? defaultAuditLog(homedir())
  const records = readAudit(path)
  if (values.json) process.stdout.write(`${JSON.stringify(records, null, 2)}\n`)
  else process.stdout.write(formatAuditSummary(records))
}

function rejectUnknown(values: Record<string, unknown>, known: Record<string, unknown>): void {
  const unknown = Object.keys(values).find(name => !Object.hasOwn(known, name))
  if (unknown) throw new Error(`Unknown option --${unknown}. Run 'ultraprobe guard help' for usage.`)
}
