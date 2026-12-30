/**
 * ultraprobe guard — shared types for the runtime defense layer.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export type GuardMode = 'alert' | 'enforce'
export type GuardAction = 'allow' | 'warn' | 'deny'
export type GuardSeverity = 'low' | 'medium' | 'high' | 'critical'
export type GuardAgent = 'claude' | 'codex' | 'auto'
export type GuardSurface =
  | 'prompt'
  | 'tool-args'
  | 'tool-result'
  | 'tool-description'
  | 'shell'
  | 'path'
  | 'mcp'

export interface GuardFinding {
  rule: string
  severity: GuardSeverity
  message: string
  evidence?: string
}

export interface GuardDecision {
  action: GuardAction
  mode: GuardMode
  findings: GuardFinding[]
  reason: string
  elapsedMs: number
  atr: 'used' | 'skipped' | 'absent'
}

export interface GuardPolicy {
  mode: GuardMode
  auditLog: string
  atr: boolean
  networkAllowlist: string[]
  blockedReadPaths: string[]
  blockedWritePaths: string[]
}

export interface GuardEvent {
  surface: GuardSurface
  toolName?: string
  command?: string
  paths?: string[]
  text?: string
  cwd?: string
  home?: string
}

export interface GuardOptions {
  policy?: GuardPolicy
  policyPath?: string
  mode?: GuardMode
  logPath?: string
  cwd?: string
  home?: string
  atr?: boolean
  now?: () => number
}

export interface AuditRecord {
  ts: string
  action: GuardAction
  mode: GuardMode
  surface: GuardSurface
  tool?: string
  rules: string[]
  reason: string
  elapsedMs: number
  atr: GuardDecision['atr']
  evidence?: string[]
}
