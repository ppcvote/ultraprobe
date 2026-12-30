/**
 * ultraprobe guard — Node-only SDK entry.
 * The package entry stays browser-bundleable, so these loaders import the
 * runtime only when called. Same dynamic-import form as fetchUrl.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { GuardDecision, GuardEvent, GuardOptions, GuardPolicy } from './types.js'

async function load(spec: string): Promise<Record<string, unknown>> {
  try {
    return await import(/* webpackIgnore: true */ /* @vite-ignore */ spec) as Record<string, unknown>
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    throw new Error(`ultraprobe guard needs Node.js: ${message}`)
  }
}

export async function evaluateGuard(event: GuardEvent, options?: GuardOptions): Promise<GuardDecision> {
  const spec = './engine.js'
  const mod = await load(spec)
  return (mod.evaluateGuard as typeof evaluateGuard)(event, options)
}

export async function loadGuardPolicy(opts?: { cwd?: string; home?: string; path?: string; mode?: GuardPolicy['mode'] }): Promise<GuardPolicy> {
  const spec = './policy.js'
  const mod = await load(spec)
  return (mod.loadPolicy as (options?: { cwd?: string; home?: string; path?: string; mode?: GuardPolicy['mode'] }) => GuardPolicy)(opts)
}

export async function defaultGuardPolicy(home?: string): Promise<GuardPolicy> {
  const spec = './policy.js'
  const mod = await load(spec)
  return (mod.defaultPolicy as (home?: string) => GuardPolicy)(home)
}

export async function runHook(raw: string, options?: GuardOptions): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  const spec = './hook.js'
  const mod = await load(spec)
  return (mod.runHook as typeof runHook)(raw, options)
}

export async function runMcpProxy(options: GuardOptions & { command: string; args: string[] }): Promise<number> {
  const spec = './mcp.js'
  const mod = await load(spec)
  return (mod.runMcpProxy as typeof runMcpProxy)(options)
}

export { inspectContent } from './inspect.js'
