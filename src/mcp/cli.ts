/**
 * ultraprobe mcp — CLI entry for the stdio MCP server.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { parseArgs } from 'node:util'
import { runMcpServer } from './server.js'

export async function runMcpCli(argv: string[]): Promise<void> {
  const options = {
    root: { type: 'string' },
  } as const
  const { values, positionals } = parseArgs({ args: argv, options, allowPositionals: true, strict: false })
  const unknown = Object.keys(values).find(name => name !== 'root')
  if (unknown) throw new Error(`Unknown option --${unknown}. Usage: ultraprobe mcp [--root path]`)
  if (positionals.length > 0) throw new Error(`Unexpected argument ${positionals[0]}. Usage: ultraprobe mcp [--root path]`)
  if (values.root !== undefined && typeof values.root !== 'string') {
    throw new Error('Option --root needs a value.')
  }
  const code = await runMcpServer({ root: typeof values.root === 'string' ? values.root : undefined })
  process.exit(code)
}
