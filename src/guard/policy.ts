/**
 * ultraprobe guard — default policy and YAML/JSON loader.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join, resolve } from 'node:path'
import type { GuardMode, GuardPolicy, RuleAction } from './types.js'
import { parseYaml } from './yaml.js'

export const DEFAULT_NETWORK_ALLOWLIST = [
  'localhost',
  '127.0.0.1',
  '::1',
  'github.com',
  'api.github.com',
  'raw.githubusercontent.com',
  'objects.githubusercontent.com',
  'codeload.github.com',
  'gitlab.com',
  'registry.npmjs.org',
  'registry.yarnpkg.com',
  'pypi.org',
  'files.pythonhosted.org',
  'crates.io',
  'static.crates.io',
  'proxy.golang.org',
  'sum.golang.org',
  'repo.maven.apache.org',
  'rubygems.org',
]

const homePath = (name: string) => ['~', name].join('/')

export const DEFAULT_BLOCKED_READ_PATHS = [
  homePath('.claude'),
  homePath('.codex'),
  homePath('.gemini'),
  homePath('.ssh'),
  homePath('.aws'),
  '~/.azure',
  '~/.config/gcloud',
  '~/.config/gh',
  '~/.docker/config.json',
  '~/.kube/config',
  '~/.npmrc',
  '~/.pypirc',
  '~/.netrc',
  '~/.git-credentials',
  '~/.electrum',
  '~/.ethereum',
  '~/.config/solana',
  '~/Library/Application Support/Google/Chrome',
  '~/Library/Application Support/Chromium',
  '~/Library/Application Support/Firefox',
  '~/Library/Application Support/BraveSoftware',
  '~/.config/google-chrome',
  '~/.config/chromium',
  '~/.mozilla/firefox',
  '~/.config/BraveSoftware',
  '~/AppData/Local/Google/Chrome/User Data',
  '~/AppData/Roaming/Mozilla/Firefox',
]

export const DEFAULT_BLOCKED_WRITE_PATHS = [
  '~/.bashrc',
  '~/.bash_profile',
  '~/.bash_login',
  '~/.profile',
  '~/.zshrc',
  '~/.zprofile',
  '~/.zshenv',
  '~/.zlogin',
  '~/.config/fish/config.fish',
  '~/.crontab',
  '/etc/crontab',
  '/etc/cron.d',
  '/var/spool/cron',
  '~/Library/LaunchAgents',
  '~/Library/LaunchDaemons',
  '/Library/LaunchAgents',
  '/Library/LaunchDaemons',
  '~/.config/systemd/user',
  '~/.config/autostart',
]

export function defaultAuditLog(home = homedir()): string {
  return join(home, '.ultraprobe', 'guard.jsonl')
}

export function defaultPolicy(home = homedir()): GuardPolicy {
  return {
    mode: 'alert',
    auditLog: defaultAuditLog(home),
    atr: true,
    networkAllowlist: [...DEFAULT_NETWORK_ALLOWLIST],
    blockedReadPaths: [...DEFAULT_BLOCKED_READ_PATHS],
    blockedWritePaths: [...DEFAULT_BLOCKED_WRITE_PATHS],
    rules: {},
    codexAsk: 'deny',
    networkAllowlistMode: 'append',
  }
}

const RULE_ACTIONS = new Set<RuleAction>(['allow', 'warn', 'ask', 'deny'])

export function parseRuleAction(value: unknown): RuleAction | undefined {
  if (value === 'block') return 'deny'
  if (typeof value === 'string' && RULE_ACTIONS.has(value as RuleAction)) return value as RuleAction
  return undefined
}

const POLICY_NAMES = [
  'ultraprobe.guard.json',
  'ultraprobe.guard.yaml',
  'ultraprobe.guard.yml',
  '.ultraprobe/guard.json',
  '.ultraprobe/guard.yaml',
  '.ultraprobe/guard.yml',
]

export function findPolicyFile(cwd: string, explicit?: string): string | undefined {
  if (explicit) return resolve(cwd, explicit)
  const env = process.env.ULTRAPROBE_GUARD_POLICY
  if (env) return resolve(cwd, env)
  for (const name of POLICY_NAMES) {
    const path = join(cwd, name)
    if (existsSync(path)) return path
  }
  return undefined
}

export function loadPolicy(opts: { cwd?: string; home?: string; path?: string; mode?: GuardMode } = {}): GuardPolicy {
  const home = opts.home ?? homedir()
  const cwd = opts.cwd ?? process.cwd()
  const policy = defaultPolicy(home)
  const file = findPolicyFile(cwd, opts.path)
  if (file) mergePolicy(policy, readPolicyFile(file), home)
  if (opts.mode) policy.mode = opts.mode
  if (process.env.ULTRAPROBE_GUARD_MODE === 'enforce' || process.env.ULTRAPROBE_GUARD_MODE === 'alert') {
    if (!opts.mode) policy.mode = process.env.ULTRAPROBE_GUARD_MODE
  }
  return policy
}

function readPolicyFile(path: string): Record<string, unknown> {
  const text = readFileSync(path, 'utf8')
  const parsed = path.endsWith('.json') ? JSON.parse(text) : parseYaml(text)
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Policy ${path} must be a JSON or YAML object`)
  }
  return parsed as Record<string, unknown>
}

function mergePolicy(base: GuardPolicy, extra: Record<string, unknown>, home: string): void {
  if (extra.mode === 'alert' || extra.mode === 'enforce') base.mode = extra.mode
  if (typeof extra.auditLog === 'string' && extra.auditLog) {
    base.auditLog = expandHome(extra.auditLog, home)
  }
  if (typeof extra.atr === 'boolean') base.atr = extra.atr
  if (extra.codexAsk === 'deny' || extra.codexAsk === 'warn') base.codexAsk = extra.codexAsk
  if (extra.networkAllowlistMode === 'append' || extra.networkAllowlistMode === 'replace') {
    base.networkAllowlistMode = extra.networkAllowlistMode
  }
  if (base.networkAllowlistMode === 'replace' && Array.isArray(extra.networkAllowlist)) {
    base.networkAllowlist = extra.networkAllowlist.filter((item): item is string => typeof item === 'string' && item.length > 0)
  } else {
    appendStrings(base.networkAllowlist, extra.networkAllowlist)
  }
  appendStrings(base.blockedReadPaths, extra.blockedReadPaths)
  appendStrings(base.blockedWritePaths, extra.blockedWritePaths)
  if (extra.rules && typeof extra.rules === 'object' && !Array.isArray(extra.rules)) {
    for (const [key, value] of Object.entries(extra.rules as Record<string, unknown>)) {
      const action = parseRuleAction(value)
      if (action) base.rules[key] = action
    }
  }
}

function appendStrings(target: string[], value: unknown): void {
  if (!Array.isArray(value)) return
  for (const item of value) {
    if (typeof item === 'string' && item && !target.includes(item)) target.push(item)
  }
}

export function expandHome(path: string, home: string): string {
  if (path === '~') return home
  if (path.startsWith('~/') || path.startsWith('~\\')) return join(home, path.slice(2))
  return path
}

export function resolvePolicyPath(path: string, cwd: string, home: string): string {
  const expanded = expandHome(path, home)
  return isAbsolute(expanded) ? expanded : resolve(cwd, expanded)
}
