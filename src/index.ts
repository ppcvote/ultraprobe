/**
 * ultraprobe — Lighthouse for AI agents
 * Security scanner, PII protection, prompt defense audit
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

// Core (zero deps, sync)
export { scanDefense, hasSuspiciousUnicode } from './core/defense.js'
export { detectPii, redactText, createVault, restore } from './core/pii.js'
export { guard, createGuard } from './core/guard.js'
export { sanitizeInput, containsMaliciousPatterns } from './core/sanitize.js'
export { evaluateGuard, loadGuardPolicy, defaultGuardPolicy, inspectContent, runHook, runMcpProxy } from './guard/sdk.js'
export type {
  GuardDecision,
  GuardFinding,
  GuardPolicy,
  GuardEvent as RuntimeGuardEvent,
  GuardMode,
  GuardAction,
} from './guard/index.js'

// Router
export { routeRequest } from './router/router.js'
export { calculateCost, estimateTokens, PRICING } from './router/cost.js'
export { ADAPTERS } from './router/providers.js'

// Web Scanners
export { fetchUrl } from './web/fetch.js'
export { runSeoScan } from './web/seo.js'
export { runAeoScan } from './web/aeo.js'
export { runAaoScan } from './web/aao.js'
export { detectChatbots } from './web/chatbot.js'

// Types
export type {
  // Locale
  Locale,
  // PII
  PiiType, PiiAction, PiiMatch, PiiConfig, PiiResult, PiiVault,
  // Defense
  Grade, DefenseLevel, DefenseAction, DefenseConfig, DefenseCheck, DefenseResult,
  // Router
  ProviderName, RoutingStrategy, ProviderConfig, RouterConfig,
  // Chat
  ChatMessage, ChatInputMessage, ChatContentPart, ChatRequest, ChatChoice, ChatUsage, ChatResponse,
  // Cost
  CostEstimate, BudgetConfig, UsageStats,
  // Observability
  GuardEventType, GuardEvent, ObservabilityConfig,
  // Config
  GuardConfig, ScanOutput, Guard,
  // Web Scan
  CheckStatus, WebCheck, WebCategory,
  SeoResult, AeoResult, AaoResult, AvsResult,
  ChatbotDetection, FetchResult, UrlScanResult,
  // CLI
  OutputFormat, ScanReport, CliOptions,
} from './types.js'
