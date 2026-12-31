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
    offline: { type: 'boolean' },
  } as const
  const { values, positionals } = parseArgs({ args: argv, options, allowPositionals: true, strict: false })
  const unknown = Object.keys(values).find(name => name !== 'root' && name !== 'offline')
  if (unknown) throw new Error(`Unknown option --${unknown}. Usage: ultraprobe mcp [--root path] [--offline]`)
  if (positionals.length > 0) throw new Error(`Unexpected argument ${positionals[0]}. Usage: ultraprobe mcp [--root path] [--offline]`)
  if (values.root !== undefined && typeof values.root !== 'string') {
    throw new Error('Option --root needs a value.')
  }
  if (values.offline !== undefined && typeof values.offline !== 'boolean') {
    throw new Error('Option --offline does not take a value.')
  }
  const code = await runMcpServer({
    root: typeof values.root === 'string' ? values.root : undefined,
    offline: values.offline === true,
  })
  process.exit(code)
}
