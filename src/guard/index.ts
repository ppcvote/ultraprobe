/**
 * ultraprobe guard — public runtime API.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export { evaluateGuard, eventFromHook } from './engine.js'
export { loadPolicy, defaultPolicy } from './policy.js'
export { inspectContent } from './inspect.js'
export { inspectShell } from './shell.js'
export { decideFindings, BLOCK_RULES } from './decide.js'
export { runHook } from './hook.js'
export { shouldScanAtr } from './atr.js'
export { runMcpProxy } from './mcp.js'
export type { GuardDecision, GuardFinding, GuardPolicy, GuardEvent, GuardMode, GuardAction } from './types.js'
