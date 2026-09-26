/**
 * ultraprobe — Provider Adapters
 * OpenAI, Anthropic, Gemini, Custom
 * Transforms between OpenAI-compatible format and provider-native formats
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { ProviderConfig, ChatRequest, ChatResponse, ChatUsage, ProviderName } from '../types.js'

export interface ProviderAdapter {
  name: ProviderName
  buildRequest(req: ChatRequest, config: ProviderConfig): { url: string; headers: Record<string, string>; body: unknown }
  parseResponse(raw: unknown, model: string): { choices: ChatResponse['choices']; usage: ChatUsage }
}

// ── OpenAI ──────────────────────────────────────────────────
export const openaiAdapter: ProviderAdapter = {
  name: 'openai',
  buildRequest(req, config) {
    const baseUrl = config.baseUrl || 'https://api.openai.com'
    return {
      url: `${baseUrl}/v1/chat/completions`,
      headers: {
        'Authorization': `Bearer ${config.apiKey}`,
        'Content-Type': 'application/json',
        ...config.headers,
      },
      body: {
        model: config.models?.[req.model] || req.model,
        messages: req.messages,
        temperature: req.temperature,
        max_tokens: req.max_tokens,
        stream: req.stream ?? false,
        response_format: req.response_format,
      },
    }
  },
  parseResponse(raw: any) {
    return {
      choices: raw.choices || [],
      usage: raw.usage || { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
    }
  },
}

// ── Anthropic ───────────────────────────────────────────────
export const anthropicAdapter: ProviderAdapter = {
  name: 'anthropic',
  buildRequest(req, config) {
    const baseUrl = config.baseUrl || 'https://api.anthropic.com'
    const systemMsg = req.messages.find(m => m.role === 'system')
    const nonSystemMsgs = req.messages.filter(m => m.role !== 'system')

    return {
      url: `${baseUrl}/v1/messages`,
      headers: {
        'x-api-key': config.apiKey,
        'Content-Type': 'application/json',
        'anthropic-version': '2023-06-01',
        ...config.headers,
      },
      body: {
        model: config.models?.[req.model] || req.model,
        max_tokens: req.max_tokens || 4096,
        ...(systemMsg ? { system: systemMsg.content } : {}),
        messages: nonSystemMsgs.map(m => ({ role: m.role, content: m.content })),
        temperature: req.temperature,
      },
    }
  },
  parseResponse(raw: any, model: string) {
    const text = raw.content?.[0]?.text || ''
    return {
      choices: [{
        index: 0,
        message: { role: 'assistant' as const, content: text },
        finish_reason: 'stop' as const,
      }],
      usage: {
        prompt_tokens: raw.usage?.input_tokens || 0,
        completion_tokens: raw.usage?.output_tokens || 0,
        total_tokens: (raw.usage?.input_tokens || 0) + (raw.usage?.output_tokens || 0),
      },
    }
  },
}

// ── Gemini (routed via OpenRouter) ──────────────────────────
// 2026-06-26: Migrated from direct generativelanguage.googleapis.com → OpenRouter.
// Reason: the previous Google AI Studio key was revoked, all direct
// Gemini calls returned HTTP 401. OpenRouter exposes the same upstream model
// (google/gemini-2.5-flash) behind an OpenAI-compatible /chat/completions
// endpoint, so we keep the `gemini` provider slot (preserves cost-strategy
// priority = 0) while swapping the auth + wire format.
//
// Override defaults via ProviderConfig:
//   baseUrl     — default https://openrouter.ai/api/v1
//   models      — map your internal name → OpenRouter slug, e.g.
//                 { 'gemini-2.5-flash': 'google/gemini-2.5-flash' }
//                 (a sensible default mapping is applied below for the
//                 common flash / pro aliases when no override is given)
const GEMINI_MODEL_DEFAULTS: Record<string, string> = {
  'gemini-2.5-flash': 'google/gemini-2.5-flash',
  'gemini-2.5-pro': 'google/gemini-2.5-pro',
  'gemini-2.0-flash': 'google/gemini-2.0-flash-001',
  'gemini-1.5-flash': 'google/gemini-flash-1.5',
  'gemini-1.5-pro': 'google/gemini-pro-1.5',
}

function resolveGeminiModel(name: string, override?: Record<string, string>): string {
  if (override?.[name]) return override[name]
  if (GEMINI_MODEL_DEFAULTS[name]) return GEMINI_MODEL_DEFAULTS[name]
  // Already an OpenRouter slug (contains "/") or unknown — pass through.
  return name
}

export const geminiAdapter: ProviderAdapter = {
  name: 'gemini',
  buildRequest(req, config) {
    const baseUrl = config.baseUrl || 'https://openrouter.ai/api/v1'
    const model = resolveGeminiModel(req.model, config.models)
    return {
      url: `${baseUrl}/chat/completions`,
      headers: {
        'Authorization': `Bearer ${config.apiKey}`,
        'Content-Type': 'application/json',
        // OpenRouter recommends these for analytics / rate-limit fairness.
        'HTTP-Referer': 'https://ultralab.tw',
        'X-Title': 'ultraprobe',
        ...config.headers,
      },
      body: {
        model,
        messages: req.messages,
        temperature: req.temperature,
        max_tokens: req.max_tokens,
        stream: req.stream ?? false,
        response_format: req.response_format,
      },
    }
  },
  parseResponse(raw: any) {
    // OpenRouter returns an OpenAI-compatible payload, identical shape to openaiAdapter.
    return {
      choices: raw.choices || [],
      usage: raw.usage || { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
    }
  },
}

// ── Custom (OpenAI-compatible) ──────────────────────────────
export const customAdapter: ProviderAdapter = {
  ...openaiAdapter,
  name: 'custom',
}

export const ADAPTERS: Record<ProviderName, ProviderAdapter> = {
  openai: openaiAdapter,
  anthropic: anthropicAdapter,
  gemini: geminiAdapter,
  custom: customAdapter,
}
