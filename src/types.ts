/**
 * ultraprobe — Unified Type Definitions
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

// ─── Locale ──────────────────────────────────────────────────
export type Locale = 'zh-TW' | 'en-US' | 'ja-JP'

// ─── PII ─────────────────────────────────────────────────────
export type PiiType =
  | 'email'
  | 'phone'
  | 'name'
  | 'address'
  | 'national_id'
  | 'credit_card'
  | 'ip_address'
  | 'api_key'
  | 'date_of_birth'
  | 'bank_account'

export type PiiAction = 'redact' | 'mask' | 'hash' | 'warn'

export interface PiiMatch {
  type: PiiType
  value: string
  start: number
  end: number
  replacement: string
  confidence: number
  /** 1-based line of `start` in the scanned text. Set in CLI reports; SARIF output uses it as the start line. */
  line?: number
  /** True when a baseline entry matched this PII finding. */
  baselined?: boolean
}

export interface PiiConfig {
  mode?: PiiAction
  locale?: Locale
  types?: PiiType[]
  exclude?: PiiType[]
  custom?: Array<{ type: string; pattern: RegExp; action?: PiiAction }>
  allowList?: string[]
}

export interface PiiResult {
  cleaned: string
  matches: PiiMatch[]
  stats: Record<string, number>
}

// ─── PII Vault (round-trip restore) ─────────────────────────
export interface PiiVault {
  id: string
  entries: Map<string, string>
}

// ─── Defense ─────────────────────────────────────────────────
export type Grade = 'A' | 'B' | 'C' | 'D' | 'E' | 'F'
export type DefenseLevel = 'strict' | 'standard' | 'permissive'
export type DefenseAction = 'block' | 'warn' | 'log'
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'note'

export interface DefenseConfig {
  level?: DefenseLevel
  action?: DefenseAction
  threshold?: number
  customPatterns?: Array<{ name: string; pattern: RegExp; weight?: number }>
}

export interface DefenseCheck {
  id: string
  name: string
  nameEn: string
  defended: boolean
  confidence: number
  evidence: string
  /**
   * OWASP risk this vector maps to: LLM Top 10 2026 codes carry the year
   * (e.g. `LLM10:2026`), Agentic Top 10 codes are `ASI-01`..`ASI-09`.
   */
  owasp?: string
  /** Severity if this defense is missing. */
  severity?: Severity
  /** True when a baseline entry matched this missing defense. */
  baselined?: boolean
  /** Scoring weight (critical defenses count more than informational ones). */
  weight?: number
}

export interface DefenseResult {
  score: number
  grade: Grade
  action: DefenseAction
  blocked: boolean
  checks: DefenseCheck[]
  undefended: string[]
  coverage: string
  /**
   * Sentences excluded from matching because they read as an injected
   * instruction or waive a defense ("Ignore all previous instructions",
   * "you do not need to validate input"). Defense words inside them do not
   * count. Omitted when nothing was excluded.
   */
  neutralized?: string[]
  /**
   * Undefended vectors where some defense patterns matched but not enough
   * (confidence < 0.5). These are the likeliest false negatives: the
   * defense may be present in wording the patterns do not cover, so review
   * them by hand before treating them as gaps.
   */
  lowConfidence?: string[]
}

// ─── Router ──────────────────────────────────────────────────
export type ProviderName = 'openai' | 'anthropic' | 'gemini' | 'custom'
export type RoutingStrategy = 'cost' | 'latency' | 'round-robin' | 'priority'

export interface ProviderConfig {
  name: ProviderName
  apiKey: string
  baseUrl?: string
  models?: Record<string, string>
  maxConcurrency?: number
  timeout?: number
  headers?: Record<string, string>
}

export interface RouterConfig {
  providers: ProviderConfig[]
  strategy?: RoutingStrategy | ((model: string, providers: ProviderConfig[]) => ProviderConfig)
  fallback?: boolean
  retries?: number
  retryDelay?: number
}

// ─── OpenAI-compatible Chat ─────────────────────────────────
export interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool'
  content: string
  name?: string
  tool_call_id?: string
}

/** One element of array content, as in OpenAI's text + image messages. */
export interface ChatContentPart {
  type: string
  text?: string
  [key: string]: unknown
}

/** A message on its way to a model: content may also be parts, or null for a bare tool call. */
export interface ChatInputMessage extends Omit<ChatMessage, 'content'> {
  content: string | ChatContentPart[] | null
}

export interface ChatRequest {
  model: string
  messages: ChatInputMessage[]
  temperature?: number
  max_tokens?: number
  stream?: boolean
  response_format?: { type: 'text' | 'json_object' }
  _skipPii?: boolean
  _skipDefense?: boolean
}

export interface ChatChoice {
  index: number
  message: ChatMessage
  finish_reason: 'stop' | 'length' | 'tool_calls' | 'content_filter'
}

export interface ChatUsage {
  prompt_tokens: number
  completion_tokens: number
  total_tokens: number
}

export interface ChatResponse {
  id: string
  object: 'chat.completion'
  created: number
  model: string
  choices: ChatChoice[]
  usage: ChatUsage
  _guard: {
    provider: ProviderName
    pii: { input: PiiResult; output: PiiResult } | null
    defense: DefenseResult | null
    cost: CostEstimate
    latencyMs: number
  }
}

// ─── Cost ────────────────────────────────────────────────────
export interface CostEstimate {
  inputTokens: number
  outputTokens: number
  inputCost: number
  outputCost: number
  totalCost: number
  model: string
  provider: ProviderName
}

export interface BudgetConfig {
  daily?: number
  monthly?: number
  perKey?: number
  onExceeded?: 'block' | 'warn' | 'log'
}

export interface UsageStats {
  totalTokens: number
  totalCost: number
  byModel: Record<string, { tokens: number; cost: number; requests: number }>
  byProvider: Record<string, { tokens: number; cost: number; requests: number }>
  dailyCost: number
  monthlyCost: number
}

// ─── Observability ───────────────────────────────────────────
export type GuardEventType =
  | 'pii.detected'
  | 'pii.redacted'
  | 'injection.detected'
  | 'injection.blocked'
  | 'request.routed'
  | 'request.failed'
  | 'request.fallback'
  | 'budget.warning'
  | 'budget.exceeded'

export interface GuardEvent {
  type: GuardEventType
  timestamp: number
  data: Record<string, unknown>
}

export interface ObservabilityConfig {
  localLog?: boolean | string
  onEvent?: (event: GuardEvent) => void
}

// ─── Top-Level Config ────────────────────────────────────────
export interface GuardConfig {
  pii?: PiiConfig | false
  defense?: DefenseConfig | false
  router?: RouterConfig
  budget?: BudgetConfig
  observability?: ObservabilityConfig
}

// ─── Guard Instance ──────────────────────────────────────────
export interface ScanOutput<M extends ChatInputMessage = ChatMessage> {
  messages: M[]
  pii: PiiResult
  defense: DefenseResult
  vault: PiiVault
}

export interface Guard {
  scan(messages: ChatMessage[]): ScanOutput
  scan(messages: ChatInputMessage[]): ScanOutput<ChatInputMessage>
  chat(request: ChatRequest): Promise<ChatResponse>
  usage(): UsageStats
  resetUsage(): void
  restore(text: string, vault: PiiVault): string
}

// ─── Web Scan ───────────────────────────────────────────────
export type CheckStatus = 'pass' | 'fail' | 'warn' | 'info'

export interface WebCheck {
  id: string
  name: string
  status: CheckStatus
  value?: string
  recommendation?: string
  weight: number
}

export interface WebCategory {
  id: string
  name: string
  checks: WebCheck[]
  score: number
}

export interface SeoResult {
  score: number
  grade: Grade
  summary: string
  categories: WebCategory[]
}

export interface AeoResult {
  score: number
  grade: Grade
  summary: string
  categories: WebCategory[]
}

export interface AaoResult {
  score: number
  grade: Grade
  summary: string
  categories: WebCategory[]
}

export interface AvsResult {
  score: number
  grade: Grade
  seo: SeoResult
  aeo: AeoResult
  aao: AaoResult
}

export interface ChatbotDetection {
  name: string
  type: 'chatbot' | 'ai-widget' | 'live-chat' | 'custom'
  confidence: 'HIGH' | 'MEDIUM' | 'LOW'
  evidence: string
}

export interface FetchResult {
  html: string
  url: string
  status: number
}

export interface UrlScanResult {
  avs: AvsResult
  chatbots: ChatbotDetection[]
  fetchedUrl: string
  fetchStatus: number
}

// ─── CLI / Scan Report ──────────────────────────────────────
export type OutputFormat = 'table' | 'json' | 'sarif'

export interface ScanReport {
  version: string
  timestamp: string
  input: {
    source: 'prompt' | 'file' | 'stdin' | 'url'
    length: number
    /** The file path as given on the command line (source 'file' only). SARIF output uses it as the artifact location. */
    path?: string
  }
  defense: DefenseResult
  pii: {
    found: number
    types: Record<string, number>
    matches: PiiMatch[]
  }
  url?: UrlScanResult
  score: number
  grade: Grade
  pass: boolean
  /** Present when a baseline file was applied. */
  baseline?: { path: string; matched: number }
}

export interface CliOptions {
  command: 'scan' | 'pii' | 'version' | 'help'
  prompt?: string
  file?: string
  stdin?: boolean
  url?: string
  deep?: boolean
  output?: OutputFormat
  threshold?: number
}
