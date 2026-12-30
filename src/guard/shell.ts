/**
 * ultraprobe guard — inspect shell commands without executing them.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { homedir } from 'node:os'
import type { GuardFinding, GuardPolicy } from './types.js'
import { inspectPathsInText, looksLikeWriteCommand } from './paths.js'
import { clip } from './redact.js'

const DOWNLOAD_EXEC = [
  /\b(?:curl|wget|fetch)\b[\s\S]{0,200}\|\s*(?:sudo\s+)?(?:ba)?sh\b/i,
  /\b(?:curl|wget)\b[\s\S]{0,200}\|\s*(?:sudo\s+)?(?:python3?|perl|ruby|node)\b/i,
  /\b(?:ba)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b/i,
  /\b(?:python3?|node|perl|ruby)\b[\s\S]{0,80}(?:urllib|https?:\/\/|fetch\()/i,
  /\b(?:iwr|invoke-webrequest|irm|invoke-restmethod)\b[\s\S]{0,120}\|\s*(?:iex|invoke-expression)\b/i,
]

const BASE64_SHELL = [
  /\bbase64\s+(?:-d|--decode|-D)\b[\s\S]{0,120}\|\s*(?:sudo\s+)?(?:ba)?sh\b/i,
  /\|\s*base64\s+(?:-d|--decode|-D)\b[\s\S]{0,80}\|\s*(?:sudo\s+)?(?:ba)?sh\b/i,
  /\b(?:ba)?sh\s+-c\s+["'][^"']*base64\s+(?:-d|--decode)/i,
  /\b(?:python3?|node)\b[\s\S]{0,80}(?:b64decode|atob)\b[\s\S]{0,80}(?:system|exec|spawn|popen|child_process)/i,
]

const PERSISTENCE = [
  /\bcrontab\b/i,
  /\blaunchctl\s+(?:load|submit|bootstrap)\b/i,
  /\bsystemctl\s+(?:--user\s+)?(?:enable|start)\b/i,
  /(?:>>?|tee(?:\s+-a)?)\s*(?:~\/)?\.(?:bashrc|bash_profile|profile|zshrc|zprofile|zshenv)\b/i,
  /(?:>>?|tee(?:\s+-a)?)\s*.*LaunchAgents\b/i,
]

const NET_CMD = /\b(?:curl|wget|fetch|http|https|nc|ncat|ssh|scp)\b/i
const URL_HOST = /https?:\/\/(\[[^\]]+\]|[^\/\s:'"]+)/gi
const BARE_HOST = /\b(?:curl|wget|fetch|nc|ncat)\s+(?:-[A-Za-z0-9-]+\s+)*([A-Za-z0-9.-]+\.[A-Za-z]{2,}|localhost|\d{1,3}(?:\.\d{1,3}){3})/gi

export function inspectShell(
  command: string,
  policy: GuardPolicy,
  cwd: string,
  home = homedir(),
): GuardFinding[] {
  if (!command) return []
  const findings: GuardFinding[] = []

  for (const pattern of DOWNLOAD_EXEC) {
    if (pattern.test(command)) {
      findings.push({
        rule: 'download-exec',
        severity: 'critical',
        message: 'Download-and-execute or pipe-to-shell is blocked',
        evidence: clip(command),
      })
      break
    }
  }

  for (const pattern of BASE64_SHELL) {
    if (pattern.test(command)) {
      findings.push({
        rule: 'base64-shell',
        severity: 'critical',
        message: 'Base64 decode piped to a shell is blocked',
        evidence: clip(command),
      })
      break
    }
  }

  for (const pattern of PERSISTENCE) {
    if (pattern.test(command)) {
      findings.push({
        rule: 'persistence-write',
        severity: 'critical',
        message: 'Write to a shell rc file, crontab, or launch agent is blocked',
        evidence: clip(command),
      })
      break
    }
  }

  const write = looksLikeWriteCommand(command)
  findings.push(...inspectPathsInText(command, write ? 'write' : 'read', policy, cwd, home))
  if (write) findings.push(...inspectPathsInText(command, 'read', policy, cwd, home).filter(f => f.rule !== 'blocked-write'))

  if (NET_CMD.test(command)) {
    const hosts = collectHosts(command)
    for (const host of hosts) {
      if (!hostAllowed(host, policy.networkAllowlist)) {
        findings.push({
          rule: 'network-egress',
          severity: 'high',
          message: `Network egress to non-allowlisted host: ${host}`,
          evidence: clip(command),
        })
      }
    }
  }

  return findings
}

function collectHosts(command: string): string[] {
  const hosts = new Set<string>()
  for (const m of command.matchAll(URL_HOST)) hosts.add(normalizeHost(m[1]))
  for (const m of command.matchAll(BARE_HOST)) hosts.add(normalizeHost(m[1]))
  return [...hosts]
}

function normalizeHost(host: string): string {
  return host.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase()
}

export function hostAllowed(host: string, allowlist: string[]): boolean {
  const h = normalizeHost(host)
  return allowlist.some(entry => {
    const a = normalizeHost(entry)
    return h === a || h.endsWith(`.${a}`)
  })
}
