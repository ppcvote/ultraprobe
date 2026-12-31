/**
 * ultraprobe — documented MCP client config locations.
 * Paths come from each client's published docs. This module only lists files;
 * it never starts a configured server.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'

export type McpClientId = 'claude-desktop' | 'claude-code' | 'cursor' | 'vscode'

export interface McpConfigLocation {
  client: McpClientId
  /** Human label used in reports. */
  label: string
  path: string
  /** Official documentation that names this path. */
  docs: string
}

export interface DiscoverMcpConfigOptions {
  platform?: NodeJS.Platform
  homedir?: string
  cwd?: string
  env?: NodeJS.ProcessEnv
  exists?: (path: string) => boolean
}

const DOCS = {
  claudeDesktop: 'https://modelcontextprotocol.io/docs/2026-07-28/develop/connect-local-servers',
  claudeCode: 'https://code.claude.com/docs/en/mcp',
  cursor: 'https://cursor.com/docs/mcp',
  vscode: 'https://code.visualstudio.com/docs/agents/reference/mcp-configuration',
} as const

function homeOf(options: DiscoverMcpConfigOptions): string {
  return options.homedir ?? homedir()
}

function envOf(options: DiscoverMcpConfigOptions): NodeJS.ProcessEnv {
  return options.env ?? process.env
}

function platformOf(options: DiscoverMcpConfigOptions): NodeJS.Platform {
  return options.platform ?? process.platform
}

/** Claude Desktop config path for one OS, from the MCP local-server guide. */
export function claudeDesktopConfigPath(options: DiscoverMcpConfigOptions = {}): string {
  const platform = platformOf(options)
  const home = homeOf(options)
  const env = envOf(options)
  if (platform === 'darwin') {
    return join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json')
  }
  if (platform === 'win32') {
    const appData = typeof env.APPDATA === 'string' && env.APPDATA.trim() !== ''
      ? env.APPDATA
      : join(home, 'AppData', 'Roaming')
    return join(appData, 'Claude', 'claude_desktop_config.json')
  }
  const xdg = typeof env.XDG_CONFIG_HOME === 'string' && env.XDG_CONFIG_HOME.trim() !== ''
    ? env.XDG_CONFIG_HOME
    : join(home, '.config')
  return join(xdg, 'Claude', 'claude_desktop_config.json')
}

/** Claude Code user file. CLAUDE_CONFIG_DIR replaces the home directory when set. */
export function claudeCodeUserConfigPath(options: DiscoverMcpConfigOptions = {}): string {
  const env = envOf(options)
  const home = homeOf(options)
  const dir = typeof env.CLAUDE_CONFIG_DIR === 'string' && env.CLAUDE_CONFIG_DIR.trim() !== ''
    ? env.CLAUDE_CONFIG_DIR
    : home
  return join(dir, '.claude.json')
}

/**
 * Known config files for the current user and working directory.
 * Missing files are omitted. Order is stable: Desktop, Claude Code project,
 * Claude Code user, Cursor project, Cursor user, VS Code workspace.
 */
export function knownMcpConfigLocations(options: DiscoverMcpConfigOptions = {}): McpConfigLocation[] {
  const home = homeOf(options)
  const cwd = resolve(options.cwd ?? process.cwd())
  return [
    {
      client: 'claude-desktop',
      label: 'Claude Desktop',
      path: claudeDesktopConfigPath(options),
      docs: DOCS.claudeDesktop,
    },
    {
      client: 'claude-code',
      label: 'Claude Code project',
      path: join(cwd, '.mcp.json'),
      docs: DOCS.claudeCode,
    },
    {
      client: 'claude-code',
      label: 'Claude Code user',
      path: claudeCodeUserConfigPath(options),
      docs: DOCS.claudeCode,
    },
    {
      client: 'cursor',
      label: 'Cursor project',
      path: join(cwd, '.cursor', 'mcp.json'),
      docs: DOCS.cursor,
    },
    {
      client: 'cursor',
      label: 'Cursor user',
      path: join(home, '.cursor', 'mcp.json'),
      docs: DOCS.cursor,
    },
    {
      client: 'vscode',
      label: 'VS Code workspace',
      path: join(cwd, '.vscode', 'mcp.json'),
      docs: DOCS.vscode,
    },
  ]
}

export function discoverMcpConfigFiles(options: DiscoverMcpConfigOptions = {}): McpConfigLocation[] {
  const exists = options.exists ?? existsSync
  const seen = new Set<string>()
  const found: McpConfigLocation[] = []
  for (const location of knownMcpConfigLocations(options)) {
    const key = resolve(location.path)
    if (seen.has(key)) continue
    if (!exists(location.path)) continue
    seen.add(key)
    found.push(location)
  }
  return found
}

/** Project-local MCP configs under one workspace. Never includes a user home directory. */
export function projectMcpConfigLocations(root: string): McpConfigLocation[] {
  const cwd = resolve(root)
  return [
    {
      client: 'claude-code',
      label: 'Claude Code project',
      path: join(cwd, '.mcp.json'),
      docs: DOCS.claudeCode,
    },
    {
      client: 'cursor',
      label: 'Cursor project',
      path: join(cwd, '.cursor', 'mcp.json'),
      docs: DOCS.cursor,
    },
    {
      client: 'vscode',
      label: 'VS Code workspace',
      path: join(cwd, '.vscode', 'mcp.json'),
      docs: DOCS.vscode,
    },
  ]
}

export function discoverProjectMcpConfigFiles(root: string, exists: (path: string) => boolean = existsSync): McpConfigLocation[] {
  return projectMcpConfigLocations(root).filter(location => exists(location.path))
}

export function clientForConfigPath(path: string): McpClientId | 'unknown' {
  const norm = path.replace(/\\/g, '/').toLowerCase()
  if (norm.endsWith('/claude_desktop_config.json')) return 'claude-desktop'
  if (norm.endsWith('/.claude.json') || norm.endsWith('/.mcp.json')) return 'claude-code'
  if (norm.endsWith('/.cursor/mcp.json')) return 'cursor'
  if (norm.endsWith('/.vscode/mcp.json')) return 'vscode'
  return 'unknown'
}

function realOrResolved(path: string): string {
  try {
    return realpathSync(path)
  } catch {
    return resolve(path)
  }
}

function samePath(a: string, b: string): boolean {
  if (process.platform === 'win32') return a.toLowerCase() === b.toLowerCase()
  return a === b
}

/** True when `realPath` is one of the documented client config files for this user and cwd. */
export function isKnownMcpConfigPath(realPath: string, options: DiscoverMcpConfigOptions = {}): boolean {
  const target = realOrResolved(realPath)
  for (const location of knownMcpConfigLocations(options)) {
    if (samePath(realOrResolved(location.path), target)) return true
  }
  return false
}
