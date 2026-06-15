/**
 * ultraprobe — Provider Adapters
 * OpenAI, Anthropic, Gemini, Custom
 * Transforms between OpenAI-compatible format and provider-native formats
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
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

// ── Gemini ───────────────────────────────────────────────────
export const geminiAdapter: ProviderAdapter = {
  name: 'gemini',
  buildRequest(req, config) {
    const model = config.models?.[req.model] || req.model
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${config.apiKey}`
    const systemMsg = req.messages.find(m => m.role === 'system')

    return {
      url,
      headers: { 'Content-Type': 'application/json', ...config.headers },
      body: {
        ...(systemMsg ? { systemInstruction: { parts: [{ text: systemMsg.content }] } } : {}),
        contents: req.messages
          .filter(m => m.role !== 'system')
          .map(m => ({
            role: m.role === 'assistant' ? 'model' : 'user',
            parts: [{ text: m.content }],
          })),
        generationConfig: {
          temperature: req.temperature,
          maxOutputTokens: req.max_tokens,
        },
      },
    }
  },
  parseResponse(raw: any) {
    const text = raw.candidates?.[0]?.content?.parts?.[0]?.text || ''
    const usage = raw.usageMetadata || {}
    return {
      choices: [{
        index: 0,
        message: { role: 'assistant' as const, content: text },
        finish_reason: 'stop' as const,
      }],
      usage: {
        prompt_tokens: usage.promptTokenCount || 0,
        completion_tokens: usage.candidatesTokenCount || 0,
        total_tokens: (usage.promptTokenCount || 0) + (usage.candidatesTokenCount || 0),
      },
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
