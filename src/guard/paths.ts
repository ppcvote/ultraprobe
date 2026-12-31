/**
 * ultraprobe guard — path checks for credential stores and persistence files.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, resolve } from 'node:path'
import type { GuardFinding, GuardPolicy } from './types.js'
import { expandHome, resolvePolicyPath } from './policy.js'
import { clip } from './redact.js'

const ENV_NAME = '.' + 'env'
const ENV_SAFE = /\.env\.(?:example|sample|template|dist)$/i
const SSH_KEY = /(?:^|[\\/])(?:id_(?:rsa|dsa|ecdsa|ed25519)|.*\.pem|.*_key)$/i
const WALLET_FILE = /(?:^|[\\/])(?:wallet\.dat|UTC--.+|.*\.wallet)$/i

export function normalizePath(input: string, cwd: string, home: string): string {
  const expanded = expandHome(input.replace(/\\/g, '/'), home)
  const abs = isAbsolute(expanded) ? expanded : resolve(cwd, expanded)
  return abs.replace(/\\/g, '/')
}

function under(path: string, root: string): boolean {
  let a = path.replace(/\\/g, '/').replace(/\/+$/, '')
  let b = root.replace(/\\/g, '/').replace(/\/+$/, '')
  // Windows paths are case-insensitive; keep POSIX comparison exact.
  if (process.platform === 'win32') {
    a = a.toLowerCase()
    b = b.toLowerCase()
  }
  return a === b || a.startsWith(`${b}/`)
}

function isEnvSecret(path: string): boolean {
  const name = basename(path)
  if (ENV_SAFE.test(name)) return false
  return name === ENV_NAME || name.startsWith(ENV_NAME + '.')
}

export function inspectPath(
  raw: string,
  kind: 'read' | 'write',
  policy: GuardPolicy,
  cwd: string,
  home = homedir(),
): GuardFinding[] {
  if (!raw) return []
  if (raw.includes('\0')) {
    return [{
      rule: 'blocked-nul',
      severity: 'critical',
      message: 'Path contains a NUL byte',
      evidence: clip(raw.replace(/\0/g, '')),
    }]
  }
  const findings: GuardFinding[] = []
  for (const path of pathCandidates(raw, cwd, home)) {
    findings.push(...inspectNormalizedPath(path, kind, policy, cwd, home))
  }
  return dedupe(findings)
}

function pathCandidates(raw: string, cwd: string, home: string): string[] {
  const unresolved = normalizePath(raw, cwd, home)
  const out = [unresolved]
  try {
    if (existsSync(unresolved)) out.push(realpathSync(unresolved).replace(/\\/g, '/'))
    else {
      const parent = dirname(unresolved)
      if (existsSync(parent)) out.push(join(realpathSync(parent), basename(unresolved)).replace(/\\/g, '/'))
    }
  } catch {
    // Keep the unresolved path if realpath fails.
  }
  return [...new Set(out)]
}

function inspectNormalizedPath(
  path: string,
  kind: 'read' | 'write',
  policy: GuardPolicy,
  cwd: string,
  home: string,
): GuardFinding[] {
  const findings: GuardFinding[] = []
  const list = kind === 'read' ? policy.blockedReadPaths : policy.blockedWritePaths
  for (const entry of list) {
    const root = resolvePolicyPath(entry, cwd, home).replace(/\\/g, '/')
    const roots = [root]
    try {
      if (existsSync(root)) roots.push(realpathSync(root).replace(/\\/g, '/'))
    } catch { /* keep unresolved root */ }
    if (roots.some(candidate => under(path, candidate))) {
      findings.push({
        rule: kind === 'read' ? 'blocked-read' : 'blocked-write',
        severity: 'critical',
        message: kind === 'read'
          ? `Read of a protected path is blocked: ${entry}`
          : `Write to a protected path is blocked: ${entry}`,
        evidence: clip(path),
      })
      break
    }
  }
  if (kind === 'read' && isEnvSecret(path)) {
    findings.push({
      rule: 'blocked-env',
      severity: 'critical',
      message: 'Read of a dotenv credential file is blocked',
      evidence: clip(path),
    })
  }
  if (kind === 'read' && /(?:^|\/)\.ssh\//.test(path) && SSH_KEY.test(path) && !path.endsWith('.pub')) {
    findings.push({
      rule: 'blocked-ssh-key',
      severity: 'critical',
      message: 'Read of an SSH private key is blocked',
      evidence: clip(path),
    })
  }
  if (kind === 'read' && WALLET_FILE.test(path)) {
    findings.push({
      rule: 'blocked-wallet',
      severity: 'high',
      message: 'Read of a wallet file is blocked',
      evidence: clip(path),
    })
  }
  return findings
}

// Allow `\` so Windows paths such as C:\Users\me\.ssh\id_rsa stay one token.
const PATH_TOKEN = /(?:~|\/|\.{1,2}\/|[A-Za-z]:[\\/])[^\s'"]+|[^\s'"]*\.env(?:\.[A-Za-z0-9_-]+)?/g

/** Pull path-like tokens out of a shell command or free text. */
export function extractPaths(text: string): string[] {
  const out: string[] = []
  for (const m of text.matchAll(PATH_TOKEN)) {
    const token = m[0].replace(/[),.;]+$/, '')
    if (token.length > 1) out.push(token)
  }
  return out
}

export function inspectPathsInText(
  text: string,
  kind: 'read' | 'write',
  policy: GuardPolicy,
  cwd: string,
  home = homedir(),
): GuardFinding[] {
  const findings: GuardFinding[] = []
  for (const p of extractPaths(text)) findings.push(...inspectPath(p, kind, policy, cwd, home))
  const dotenvToken = /(?:^|[\s"'=])\.env(?:\.[A-Za-z0-9_-]+)?(?:$|[\s"'])/
  const dotenvSafe = /\.env\.(?:example|sample|template|dist)/i
  if (kind !== 'write' && dotenvToken.test(text) && !dotenvSafe.test(text)) {
    findings.push({
      rule: 'blocked-env',
      severity: 'critical',
      message: 'Read of a dotenv credential file is blocked',
      evidence: clip(text),
    })
  }
  return dedupe(findings)
}

function dedupe(findings: GuardFinding[]): GuardFinding[] {
  const seen = new Set<string>()
  return findings.filter(f => {
    const key = `${f.rule}:${f.evidence ?? ''}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

export function looksLikeWriteCommand(command: string): boolean {
  return /(?:^|[;&|]\s*|\s)(?:tee|cp|mv|install|dd|truncate)\b/.test(command)
    || /(?:^|[^>])>(?!>)/.test(command)
    || />>/.test(command)
    || /\bcrontab\b/.test(command)
    || /\blaunchctl\b/.test(command)
}
