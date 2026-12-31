/**
 * ultraprobe hooks — print, install, uninstall, and run agent hooks.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { applyInstall, applyUninstall, formatInstallReport } from './install.js'
import { hookMain } from './run.js'
import { formatPrint, type HookAgent } from './snippet.js'

const HELP = `ultraprobe hooks — run UltraProbe before an agent trusts a skill, MCP config, instruction file, workflow file, or package

USAGE
  ultraprobe hooks print     --agent claude-code|codex|cursor
  ultraprobe hooks install   --agent claude-code [--project|--user] [--yes]
  ultraprobe hooks uninstall --agent claude-code [--project|--user] [--yes]
  ultraprobe hooks run       [--agent claude-code|codex|cursor]
  ultraprobe hooks help

install and uninstall default to a dry run. Pass --yes to write.
Default settings scope is --project (project Claude settings).
The hook fails open with a warning if UltraProbe errors or the registry is unreachable.
`

function parseAgent(value: unknown, required: boolean): HookAgent | undefined {
  if (value === undefined) {
    if (required) throw new Error('Pass --agent claude-code, codex, or cursor.')
    return undefined
  }
  if (value === 'claude-code' || value === 'codex' || value === 'cursor') return value
  throw new Error(`Invalid --agent ${JSON.stringify(value)}: expected claude-code, codex, or cursor.`)
}

export async function runHooksCli(argv: string[]): Promise<void> {
  const sub = argv[0]
  const rest = argv.slice(1)
  switch (sub) {
    case 'print':
      runPrint(rest)
      return
    case 'install':
      runInstall(rest, 'install')
      return
    case 'uninstall':
      runInstall(rest, 'uninstall')
      return
    case 'run':
      await runHookCmd(rest)
      return
    case 'help':
    case '--help':
    case '-h':
    case undefined:
      process.stdout.write(HELP)
      return
    default:
      process.stderr.write(`Unknown hooks command: ${sub}\n${HELP}`)
      process.exit(2)
  }
}

function runPrint(argv: string[]): void {
  const options = { agent: { type: 'string' } } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  const unknown = Object.keys(values).find(name => name !== 'agent')
  if (unknown) throw new Error(`Unknown option --${unknown}. Usage: ultraprobe hooks print --agent claude-code|codex|cursor`)
  const agent = parseAgent(values.agent, true)!
  process.stdout.write(formatPrint(agent))
}

function runInstall(argv: string[], action: 'install' | 'uninstall'): void {
  const options = {
    agent: { type: 'string' },
    project: { type: 'boolean' },
    user: { type: 'boolean' },
    yes: { type: 'boolean' },
  } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  const unknown = Object.keys(values).find(name => !['agent', 'project', 'user', 'yes'].includes(name))
  if (unknown) throw new Error(`Unknown option --${unknown}.`)
  const agent = parseAgent(values.agent, true)!
  if (agent !== 'claude-code') {
    throw new Error(`hooks ${action} currently writes Claude Code settings only. For ${agent}, run ultraprobe hooks print --agent ${agent} and copy the snippet.`)
  }
  if (values.project === true && values.user === true) {
    throw new Error('Pass only one of --project or --user.')
  }
  const opts = {
    project: values.user !== true,
    user: values.user === true,
    yes: values.yes === true,
  }
  const result = action === 'install' ? applyInstall(opts) : applyUninstall(opts)
  process.stdout.write(formatInstallReport(result, action))
}

async function runHookCmd(argv: string[]): Promise<void> {
  const options = { agent: { type: 'string' } } as const
  const { values } = parseArgs({ args: argv, options, strict: false })
  const unknown = Object.keys(values).find(name => name !== 'agent')
  if (unknown) throw new Error(`Unknown option --${unknown}.`)
  const agent = parseAgent(values.agent, false)
  const stdin = readFileSync(0, 'utf8')
  await hookMain(stdin, { agent })
}
