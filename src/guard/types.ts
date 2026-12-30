/**
 * ultraprobe guard — shared types for the runtime defense layer.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export type GuardMode = 'alert' | 'enforce'
export type GuardAction = 'allow' | 'warn' | 'ask' | 'deny'
export type RuleAction = GuardAction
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
  source?: 'ultraprobe' | 'atr'
  maturity?: string
}

export interface GuardDecision {
  action: GuardAction
  mode: GuardMode
  findings: GuardFinding[]
  reason: string
  elapsedMs: number
  atr: 'used' | 'skipped' | 'absent' | 'failed'
}

export interface GuardPolicy {
  mode: GuardMode
  auditLog: string
  atr: boolean
  networkAllowlist: string[]
  blockedReadPaths: string[]
  blockedWritePaths: string[]
  /** Per-rule overrides: allow, warn, ask, or deny. Keys may be a rule id, `atr-stable`, or `atr-test`. */
  rules: Record<string, RuleAction>
  /**
   * Codex PreToolUse cannot return ask. Default `deny` so the hit is not silent.
   * Set `warn` to let the call proceed with a warning.
   */
  codexAsk: 'deny' | 'warn'
  /** `append` adds hosts to the default allowlist. `replace` uses only the listed hosts. */
  networkAllowlistMode: 'append' | 'replace'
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
  /** Test seam: inject ATR findings without loading the optional package. */
  atrInspect?: (text: string) => Promise<{ findings: GuardFinding[]; status: GuardDecision['atr'] }>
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
