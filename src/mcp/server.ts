/**
 * ultraprobe mcp — stdio MCP server (JSON-RPC 2.0, protocol 2025-06-18).
 * Minimal hand-rolled protocol: initialize, tools/list, tools/call, ping,
 * notifications/initialized. Zero runtime dependencies.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { VERSION } from '../version.js'
import { HARD_FILE_BYTES } from '../supply/discover.js'
import { resolveAllowedRoot } from './paths.js'
import { isToolError, scanPackageTool, scanPromptTool, scanSupplyTool, scoreTool, type McpToolContext } from './tools.js'
import type { RegistryHttp } from '../supply/registry.js'

export const MCP_PROTOCOL_VERSION = '2025-06-18'
const SUPPORTED_VERSIONS = new Set(['2025-06-18', '2025-03-26', '2024-11-05'])
const MAX_LINE_BYTES = HARD_FILE_BYTES

interface JsonRpc {
  jsonrpc?: unknown
  id?: string | number | null
  method?: unknown
  params?: unknown
}

export interface McpServerOptions {
  root?: string
  cwd?: string
  offline?: boolean
  registryHttp?: RegistryHttp
  stdin?: NodeJS.ReadableStream
  stdout?: NodeJS.WritableStream
  stderr?: NodeJS.WritableStream
}

const OFFLINE_TOOLS = [
  {
    name: 'scan_prompt',
    title: 'Scan a prompt',
    description: 'Run the 28-vector UltraProbe prompt defense audit on text. Offline, read-only, no model calls.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'System prompt, tool description, or other text to audit.' },
      },
      required: ['text'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'scan_supply',
    title: 'Scan a skill, MCP, or package folder',
    description: 'Run the offline UltraProbe supply scan on a local path inside the allowed root. Does not execute files, spawn external scanners, or call --explain.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'File or directory to scan. Must resolve inside the allowed root.' },
      },
      required: ['path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'score',
    title: 'Score scan or supply JSON',
    description: 'Compute the 0–100 UltraProbe risk score from scan or supply JSON, either inline or from a file inside the allowed root.',
    inputSchema: {
      type: 'object',
      properties: {
        results: { description: 'Scan JSON, supply JSON, a defense result, or an array of those objects.' },
        path: { type: 'string', description: 'Path to one JSON results file inside the allowed root.' },
        paths: { type: 'array', items: { type: 'string' }, description: 'Paths to JSON results files inside the allowed root.' },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
] as const

const SCAN_PACKAGE_TOOL = {
  name: 'scan_package',
  title: 'Scan a published npm or PyPI package',
  description: 'Download a published package from the official npm or PyPI registry, verify the registry integrity hash, extract it safely, and run the offline supply scan. This is the only UltraProbe MCP tool that uses the network. It never installs or executes the package. Disabled by --offline.',
  inputSchema: {
    type: 'object',
    properties: {
      spec: { type: 'string', description: 'npm:<name>[@version] or pypi:<name>[==version]' },
    },
    required: ['spec'],
    additionalProperties: false,
  },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
} as const

function toolsFor(offline: boolean) {
  return offline ? [...OFFLINE_TOOLS] : [...OFFLINE_TOOLS, SCAN_PACKAGE_TOOL]
}

function writeMessage(stdout: NodeJS.WritableStream, message: unknown): void {
  stdout.write(`${JSON.stringify(message)}\n`)
}

function rpcError(id: JsonRpc['id'], code: number, message: string, data?: unknown): Record<string, unknown> {
  const error: Record<string, unknown> = { code, message }
  if (data !== undefined) error.data = data
  return { jsonrpc: '2.0', id: id ?? null, error }
}

function rpcResult(id: JsonRpc['id'], result: unknown): Record<string, unknown> {
  return { jsonrpc: '2.0', id: id ?? null, result }
}

function toolErrorResult(message: string): Record<string, unknown> {
  return {
    content: [{ type: 'text', text: message }],
    isError: true,
  }
}

function toolOkResult(summary: string, structured: Record<string, unknown>): Record<string, unknown> {
  return {
    content: [
      { type: 'text', text: summary },
      { type: 'text', text: JSON.stringify(structured) },
    ],
    structuredContent: structured,
    isError: false,
  }
}

function negotiateVersion(requested: unknown): string {
  return typeof requested === 'string' && SUPPORTED_VERSIONS.has(requested)
    ? requested
    : MCP_PROTOCOL_VERSION
}

export async function runMcpServer(options: McpServerOptions = {}): Promise<number> {
  const stdin = options.stdin ?? process.stdin
  const stdout = options.stdout ?? process.stdout
  const stderr = options.stderr ?? process.stderr
  const cwd = options.cwd ?? process.cwd()
  const rootReal = resolveAllowedRoot(options.root ?? cwd)
  const offline = options.offline === true
  const ctx: McpToolContext = { rootReal, cwd, offline, registryHttp: options.registryHttp }
  const tools = toolsFor(offline)

  let sawInitialize = false
  let buf = ''
  let closed = false
  let queue = Promise.resolve()

  const handleLine = async (line: string): Promise<void> => {
    const trimmed = line.trim()
    if (!trimmed) return
    if (Buffer.byteLength(trimmed, 'utf8') > MAX_LINE_BYTES) {
      writeMessage(stdout, rpcError(null, -32700, `JSON-RPC message exceeds the ${MAX_LINE_BYTES} byte limit.`))
      return
    }

    let msg: JsonRpc
    try {
      msg = JSON.parse(trimmed) as JsonRpc
    } catch {
      writeMessage(stdout, rpcError(null, -32700, 'Parse error'))
      return
    }

    if (msg === null || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0') {
      writeMessage(stdout, rpcError(msg && typeof msg === 'object' ? msg.id : null, -32600, 'Invalid Request'))
      return
    }

    const isNotification = msg.id === undefined
    const method = typeof msg.method === 'string' ? msg.method : ''

    if (!method) {
      if (!isNotification) writeMessage(stdout, rpcError(msg.id, -32600, 'Invalid Request'))
      return
    }

    if (method === 'notifications/initialized') {
      return
    }
    if (method === 'notifications/cancelled' || method.startsWith('notifications/')) {
      return
    }

    if (isNotification) return

    if (method === 'ping') {
      writeMessage(stdout, rpcResult(msg.id, {}))
      return
    }

    if (method === 'initialize') {
      const params = msg.params && typeof msg.params === 'object' ? msg.params as { protocolVersion?: unknown } : {}
      sawInitialize = true
      writeMessage(stdout, rpcResult(msg.id, {
        protocolVersion: negotiateVersion(params.protocolVersion),
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'ultraprobe', title: 'UltraProbe', version: VERSION },
        instructions: offline
          ? 'Read-only UltraProbe scans. scan_prompt audits text. scan_supply reads a local path inside the allowed root. score turns scan or supply JSON into a 0-100 risk score. This server is offline: scan_package is disabled. A clean report is not proof that an item is safe.'
          : 'Read-only UltraProbe scans. scan_prompt audits text. scan_supply reads a local path inside the allowed root. score turns scan or supply JSON into a 0-100 risk score. scan_package is the only networked tool: it downloads a published npm or PyPI package from the official registry. A clean report is not proof that an item is safe.',
      }))
      return
    }

    if (!sawInitialize) {
      writeMessage(stdout, rpcError(msg.id, -32002, 'Server not initialized'))
      return
    }

    if (method === 'tools/list') {
      writeMessage(stdout, rpcResult(msg.id, { tools }))
      return
    }

    if (method === 'tools/call') {
      const params = msg.params && typeof msg.params === 'object' ? msg.params as { name?: unknown; arguments?: unknown } : {}
      const name = typeof params.name === 'string' ? params.name : ''
      if (!name) {
        writeMessage(stdout, rpcError(msg.id, -32602, 'tools/call needs a tool name'))
        return
      }
      try {
        let outcome
        if (name === 'scan_prompt') outcome = scanPromptTool(params.arguments ?? {})
        else if (name === 'scan_supply') outcome = scanSupplyTool(params.arguments ?? {}, ctx)
        else if (name === 'score') outcome = scoreTool(params.arguments ?? {}, ctx)
        else if (name === 'scan_package') {
          if (offline) {
            writeMessage(stdout, rpcError(msg.id, -32602, 'Unknown tool: scan_package'))
            return
          }
          outcome = await scanPackageTool(params.arguments ?? {}, ctx)
        } else {
          writeMessage(stdout, rpcError(msg.id, -32602, `Unknown tool: ${name}`))
          return
        }
        writeMessage(stdout, rpcResult(msg.id, toolOkResult(outcome.summary, outcome.structured)))
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err)
        if (isToolError(err) || err instanceof Error) {
          writeMessage(stdout, rpcResult(msg.id, toolErrorResult(message)))
          return
        }
        writeMessage(stdout, rpcError(msg.id, -32603, message))
      }
      return
    }

    writeMessage(stdout, rpcError(msg.id, -32601, `Method not found: ${method}`))
  }

  return await new Promise<number>(resolve => {
    const finish = (code: number) => {
      if (closed) return
      closed = true
      resolve(code)
    }

    stdin.on('data', chunk => {
      buf += typeof chunk === 'string' ? chunk : chunk.toString('utf8')
      if (Buffer.byteLength(buf, 'utf8') > MAX_LINE_BYTES && !buf.includes('\n')) {
        writeMessage(stdout, rpcError(null, -32700, `JSON-RPC message exceeds the ${MAX_LINE_BYTES} byte limit.`))
        buf = ''
        return
      }
      let idx
      while ((idx = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, idx)
        buf = buf.slice(idx + 1)
        queue = queue.then(() => handleLine(line)).catch(err => {
          const message = err instanceof Error ? err.message : String(err)
          stderr.write(`ultraprobe mcp: ${message}\n`)
        })
      }
    })
    stdin.on('end', () => {
      void queue.finally(() => finish(0))
    })
    stdin.on('error', err => {
      stderr.write(`ultraprobe mcp: ${err.message}\n`)
      finish(2)
    })
  })
}
