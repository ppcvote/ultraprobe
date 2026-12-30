/**
 * ultraprobe guard — MCP stdio proxy.
 * Sits between a client and `server cmd`, inspecting tools/list, tools/call
 * arguments, and tool results. Speaks newline-delimited JSON-RPC.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { createInterface } from 'node:readline'
import type { GuardDecision, GuardOptions } from './types.js'
import { evaluateGuard } from './engine.js'
import { findingSummary } from './engine.js'
import { loadPolicy } from './policy.js'

interface JsonRpc {
  jsonrpc?: string
  id?: string | number | null
  method?: string
  params?: Record<string, unknown>
  result?: unknown
  error?: unknown
}

interface Pending {
  method: string
  params?: Record<string, unknown>
}

export interface McpProxyOptions extends GuardOptions {
  command: string
  args: string[]
  stdin?: NodeJS.ReadableStream
  stdout?: NodeJS.WritableStream
  stderr?: NodeJS.WritableStream
}

export async function runMcpProxy(options: McpProxyOptions): Promise<number> {
  const stdin = options.stdin ?? process.stdin
  const stdout = options.stdout ?? process.stdout
  const stderr = options.stderr ?? process.stderr
  const child = spawn(options.command, options.args, { stdio: ['pipe', 'pipe', 'pipe'] })
  const pending = new Map<string, Pending>()

  child.stderr.on('data', chunk => stderr.write(chunk))

  const clientLines = createInterface({ input: stdin })
  const serverLines = createInterface({ input: child.stdout })

  const done = new Promise<number>(resolve => {
    child.on('exit', code => resolve(code ?? 0))
    child.on('error', err => {
      stderr.write(`ultraprobe guard mcp: ${err.message}\n`)
      resolve(2)
    })
  })

  const enforce = () => (options.mode ?? options.policy?.mode ?? loadPolicy({ cwd: options.cwd, home: options.home, path: options.policyPath, mode: options.mode }).mode) === 'enforce'

  clientLines.on('line', line => {
    void handleClientLine(line, child, pending, stdout, options).catch(err => {
      failMcp(err, enforce(), stderr, stdout)
    })
  })
  serverLines.on('line', line => {
    void handleServerLine(line, pending, stdout, options).catch(err => {
      failMcp(err, enforce(), stderr, stdout)
    })
  })

  stdin.on('end', () => child.stdin.end())
  return done
}

async function handleClientLine(
  line: string,
  child: ChildProcessWithoutNullStreams,
  pending: Map<string, Pending>,
  stdout: NodeJS.WritableStream,
  options: McpProxyOptions,
): Promise<void> {
  const msg = parseLine(line)
  if (!msg) {
    child.stdin.write(`${line}\n`)
    return
  }
  if (msg.id !== undefined && msg.id !== null && msg.method) {
    pending.set(String(msg.id), { method: msg.method, params: msg.params })
  }
  if (msg.method === 'tools/call') {
    const decision = await evaluateGuard({
      surface: 'tool-args',
      toolName: String(msg.params?.name ?? ''),
      text: stringify(msg.params?.arguments ?? msg.params),
      command: extractCommand(msg.params?.arguments),
      paths: extractPaths(msg.params?.arguments),
    }, options)
    if (decision.action === 'deny' || decision.action === 'ask') {
      pending.delete(String(msg.id))
      stdout.write(`${JSON.stringify(rpcError(msg.id, decision))}\n`)
      return
    }
  }
  child.stdin.write(`${JSON.stringify(msg)}\n`)
}

async function handleServerLine(
  line: string,
  pending: Map<string, Pending>,
  stdout: NodeJS.WritableStream,
  options: McpProxyOptions,
): Promise<void> {
  const msg = parseLine(line)
  if (!msg || msg.id === undefined || msg.id === null) {
    stdout.write(`${line}\n`)
    return
  }
  const wait = pending.get(String(msg.id))
  pending.delete(String(msg.id))
  if (!wait) {
    stdout.write(`${JSON.stringify(msg)}\n`)
    return
  }

  if (wait.method === 'tools/list' && msg.result && typeof msg.result === 'object') {
    const result = msg.result as { tools?: { name?: string; description?: string }[] }
    if (Array.isArray(result.tools)) {
      const kept = []
      for (const tool of result.tools) {
        const decision = await evaluateGuard({
          surface: 'tool-description',
          toolName: tool.name,
          text: `${tool.name ?? ''}\n${tool.description ?? ''}`,
        }, options)
        if (decision.action === 'deny' || decision.action === 'ask') continue
        if (decision.action === 'warn' && tool.description) {
          kept.push({ ...tool, description: `${tool.description}\n[UltraProbe guard] ${findingSummary(decision)}` })
        } else {
          kept.push(tool)
        }
      }
      msg.result = { ...result, tools: kept }
    }
  }

  if (wait.method === 'tools/call') {
    const decision = await evaluateGuard({
      surface: 'tool-result',
      toolName: String(wait.params?.name ?? ''),
      text: stringify(msg.result ?? msg.error),
    }, options)
    if (decision.action === 'deny' || decision.action === 'ask') {
      stdout.write(`${JSON.stringify(rpcError(msg.id, decision))}\n`)
      return
    }
    if (decision.action === 'warn' && msg.result && typeof msg.result === 'object') {
      msg.result = annotateResult(msg.result, findingSummary(decision))
    }
  }

  stdout.write(`${JSON.stringify(msg)}\n`)
}

function annotateResult(result: unknown, note: string): unknown {
  if (!result || typeof result !== 'object') return result
  const obj = result as { content?: { type?: string; text?: string }[] }
  if (!Array.isArray(obj.content)) return result
  return {
    ...obj,
    content: [...obj.content, { type: 'text', text: `[UltraProbe guard] ${note}` }],
  }
}

function extractCommand(args: unknown): string | undefined {
  if (!args || typeof args !== 'object') return undefined
  const obj = args as Record<string, unknown>
  return typeof obj.command === 'string' ? obj.command : undefined
}

function extractPaths(args: unknown): string[] {
  if (!args || typeof args !== 'object') return []
  const obj = args as Record<string, unknown>
  return ['path', 'file_path', 'filename', 'target'].flatMap(k => typeof obj[k] === 'string' ? [obj[k] as string] : [])
}

function failMcp(err: unknown, enforce: boolean, stderr: NodeJS.WritableStream, stdout: NodeJS.WritableStream): void {
  const message = err instanceof Error ? err.message : String(err)
  stderr.write(`ultraprobe guard mcp: ${message}\n`)
  if (enforce) {
    stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: `UltraProbe guard failed closed: ${message}` } })}\n`)
  }
}

function parseLine(line: string): JsonRpc | null {
  const trimmed = line.trim()
  if (!trimmed) return null
  try { return JSON.parse(trimmed) as JsonRpc } catch { return null }
}

function stringify(value: unknown): string {
  if (typeof value === 'string') return value
  try { return JSON.stringify(value) } catch { return String(value) }
}

function rpcError(id: JsonRpc['id'], decision: GuardDecision): JsonRpc {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: { code: -32001, message: findingSummary(decision) },
  }
}
