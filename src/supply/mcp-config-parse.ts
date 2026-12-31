/**
 * ultraprobe — read MCP client config files without starting any server.
 * Accepts the documented mcpServers and VS Code servers schemas, plus JSONC.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { readFileSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import { clientForConfigPath, type McpClientId } from './mcp-config-paths.js'

export const MAX_MCP_CONFIG_BYTES = 2_000_000

export interface McpServerEntry {
  name: string
  file: string
  client: McpClientId | 'unknown'
  /** Scope label: user, project, local, workspace, or file. */
  scope: string
  type?: string
  command?: string
  args: string[]
  env: Record<string, string>
  url?: string
  headers: Record<string, string>
  cwd?: string
}

export interface ParsedMcpConfig {
  file: string
  client: McpClientId | 'unknown'
  servers: McpServerEntry[]
}

export class McpConfigParseError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'McpConfigParseError'
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null
}

/** Strip JSONC comments and trailing commas without evaluating the text. */
export function stripJsonc(text: string): string {
  let out = ''
  let i = 0
  let inString = false
  let escape = false
  while (i < text.length) {
    const ch = text[i]
    if (inString) {
      out += ch
      if (escape) escape = false
      else if (ch === '\\') escape = true
      else if (ch === '"') inString = false
      i++
      continue
    }
    if (ch === '"') {
      inString = true
      out += ch
      i++
      continue
    }
    if (ch === '/' && text[i + 1] === '/') {
      i += 2
      while (i < text.length && text[i] !== '\n') i++
      continue
    }
    if (ch === '/' && text[i + 1] === '*') {
      i += 2
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++
      i += 2
      continue
    }
    out += ch
    i++
  }
  return out.replace(/,(\s*[}\]])/g, '$1')
}

function stringMap(value: unknown): Record<string, string> {
  const rec = asRecord(value)
  if (!rec) return {}
  const out: Record<string, string> = {}
  for (const [key, entry] of Object.entries(rec)) {
    if (typeof entry === 'string') out[key] = entry
    else if (typeof entry === 'number' || typeof entry === 'boolean') out[key] = String(entry)
  }
  return out
}

function stringList(value: unknown): string[] {
  if (!Array.isArray(value)) return []
  return value.filter((item): item is string => typeof item === 'string')
}

function commandOf(value: unknown): { command?: string; extraArgs: string[] } {
  if (typeof value === 'string' && value.trim() !== '') return { command: value, extraArgs: [] }
  if (Array.isArray(value) && value.every(item => typeof item === 'string') && value.length > 0) {
    return { command: value[0], extraArgs: value.slice(1) }
  }
  return { extraArgs: [] }
}

function readServer(
  name: string,
  raw: unknown,
  file: string,
  client: McpClientId | 'unknown',
  scope: string,
): McpServerEntry | null {
  const rec = asRecord(raw)
  if (!rec) return null
  const parsed = commandOf(rec.command)
  const args = [...parsed.extraArgs, ...stringList(rec.args)]
  return {
    name,
    file,
    client,
    scope,
    type: typeof rec.type === 'string' ? rec.type : undefined,
    command: parsed.command,
    args,
    env: stringMap(rec.env),
    url: typeof rec.url === 'string' ? rec.url : undefined,
    headers: stringMap(rec.headers),
    cwd: typeof rec.cwd === 'string' ? rec.cwd : undefined,
  }
}

function looksLikeServerEntry(value: unknown): boolean {
  const rec = asRecord(value)
  if (!rec) return false
  return typeof rec.command === 'string'
    || Array.isArray(rec.command)
    || typeof rec.url === 'string'
    || typeof rec.type === 'string'
}

/** Claude Code plugin `.mcp.json` files may list servers as top-level keys. */
function flatPluginServers(root: Record<string, unknown>): Record<string, unknown> | null {
  const reserved = new Set(['$schema', 'inputs', 'projects', 'mcpServers', 'servers'])
  const out: Record<string, unknown> = {}
  let count = 0
  for (const [key, value] of Object.entries(root)) {
    if (reserved.has(key) || !looksLikeServerEntry(value)) return null
    out[key] = value
    count++
  }
  return count > 0 ? out : null
}

function collectServers(
  map: unknown,
  file: string,
  client: McpClientId | 'unknown',
  scope: string,
): McpServerEntry[] {
  const rec = asRecord(map)
  if (!rec) return []
  const servers: McpServerEntry[] = []
  for (const [name, value] of Object.entries(rec)) {
    const entry = readServer(name, value, file, client, scope)
    if (entry) servers.push(entry)
  }
  return servers
}

function projectKeys(cwd: string): string[] {
  const resolved = resolve(cwd)
  const keys = new Set<string>([cwd, resolved, resolved.replace(/\\/g, '/')])
  if (process.platform === 'win32') {
    keys.add(resolved.replace(/\//g, '\\'))
  }
  return [...keys]
}

/**
 * Parse one config document. Claude Code user files also contribute
 * top-level mcpServers and the current project's local-scope mcpServers.
 */
export function parseMcpConfigDocument(
  text: string,
  file: string,
  options: { cwd?: string; client?: McpClientId | 'unknown' } = {},
): ParsedMcpConfig {
  let parsed: unknown
  try {
    parsed = JSON.parse(stripJsonc(text)) as unknown
  } catch {
    throw new McpConfigParseError(`MCP config is not valid JSON: ${file}`)
  }
  const root = asRecord(parsed)
  if (!root) throw new McpConfigParseError(`MCP config is not a JSON object: ${file}`)

  const client = options.client ?? clientForConfigPath(file)
  const servers: McpServerEntry[] = []

  if (root.mcpServers !== undefined) {
    const norm = file.replace(/\\/g, '/')
    const scope = client === 'claude-code' && norm.endsWith('.claude.json')
      ? 'user'
      : client === 'cursor' && /\/\.cursor\/mcp\.json$/i.test(norm)
        ? (options.cwd && resolve(file).replace(/\\/g, '/').startsWith(resolve(options.cwd).replace(/\\/g, '/')) ? 'project' : 'user')
        : 'file'
    servers.push(...collectServers(root.mcpServers, file, client, scope))
  }

  if (root.servers !== undefined) {
    servers.push(...collectServers(root.servers, file, client === 'unknown' ? 'vscode' : client, 'workspace'))
  }

  if (servers.length === 0 && root.mcpServers === undefined && root.servers === undefined) {
    const flat = flatPluginServers(root)
    if (flat) servers.push(...collectServers(flat, file, client === 'unknown' ? 'claude-code' : client, 'file'))
  }

  const projects = asRecord(root.projects)
  if (projects && options.cwd) {
    for (const key of projectKeys(options.cwd)) {
      const project = asRecord(projects[key])
      if (!project) continue
      servers.push(...collectServers(project.mcpServers, file, 'claude-code', 'local'))
      break
    }
  }

  return { file, client, servers }
}

export function readMcpConfigFile(
  path: string,
  options: { cwd?: string; client?: McpClientId | 'unknown' } = {},
): ParsedMcpConfig {
  let st
  try {
    st = statSync(path)
  } catch {
    throw new McpConfigParseError(`MCP config not found: ${path}`)
  }
  if (!st.isFile()) throw new McpConfigParseError(`MCP config is not a file: ${path}`)
  if (st.size > MAX_MCP_CONFIG_BYTES) {
    throw new McpConfigParseError(`MCP config is larger than ${MAX_MCP_CONFIG_BYTES} bytes: ${path}`)
  }
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch {
    throw new McpConfigParseError(`Cannot read MCP config: ${path}`)
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1)
  return parseMcpConfigDocument(text, path, options)
}

export function lineOfName(text: string, name: string): number {
  const needle = JSON.stringify(name)
  const idx = text.indexOf(needle)
  if (idx === -1) return 1
  return text.slice(0, idx).split(/\r?\n/).length
}
