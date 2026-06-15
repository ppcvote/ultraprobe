/**
 * ultraprobe — Cost Intelligence
 * Model pricing table + cost calculation
 * Prices in USD per 1M tokens (updated 2026-04)
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

import type { CostEstimate, ChatUsage, ProviderName } from '../types.js'

interface ModelPricing {
  input: number   // USD per 1M input tokens
  output: number  // USD per 1M output tokens
}

export const PRICING: Record<string, ModelPricing> = {
  // OpenAI
  'gpt-4o':              { input: 2.50,   output: 10.00  },
  'gpt-4o-mini':         { input: 0.15,   output: 0.60   },
  'gpt-4-turbo':         { input: 10.00,  output: 30.00  },
  'gpt-4':               { input: 30.00,  output: 60.00  },
  'gpt-3.5-turbo':       { input: 0.50,   output: 1.50   },
  'o1':                  { input: 15.00,  output: 60.00  },
  'o1-mini':             { input: 3.00,   output: 12.00  },
  'o3':                  { input: 10.00,  output: 40.00  },
  'o3-mini':             { input: 1.10,   output: 4.40   },
  'o4-mini':             { input: 1.10,   output: 4.40   },
  'gpt-4.1':             { input: 2.00,   output: 8.00   },
  'gpt-4.1-mini':        { input: 0.40,   output: 1.60   },
  'gpt-4.1-nano':        { input: 0.10,   output: 0.40   },

  // Anthropic
  'claude-sonnet-4-6':           { input: 3.00,   output: 15.00  },
  'claude-opus-4-6':             { input: 15.00,  output: 75.00  },
  'claude-haiku-4-5':            { input: 0.80,   output: 4.00   },
  'claude-3-5-sonnet-20241022':  { input: 3.00,   output: 15.00  },
  'claude-3-5-haiku-20241022':   { input: 0.80,   output: 4.00   },
  'claude-3-opus-20240229':      { input: 15.00,  output: 75.00  },

  // Google Gemini
  'gemini-2.5-pro':      { input: 1.25,   output: 10.00  },
  'gemini-2.5-flash':    { input: 0.15,   output: 0.60   },
  'gemini-2.0-flash':    { input: 0.10,   output: 0.40   },
  'gemini-1.5-pro':      { input: 1.25,   output: 5.00   },
  'gemini-1.5-flash':    { input: 0.075,  output: 0.30   },

  // Open source / local (free)
  'llama-3':             { input: 0,      output: 0      },
  'qwen-2.5':            { input: 0,      output: 0      },
  'mistral':             { input: 0,      output: 0      },
}

function fuzzyMatch(model: string): string | undefined {
  const lower = model.toLowerCase()
  // Try prefix match
  for (const key of Object.keys(PRICING)) {
    if (lower.startsWith(key.toLowerCase())) return key
  }
  // Try substring match
  for (const key of Object.keys(PRICING)) {
    if (lower.includes(key.toLowerCase())) return key
  }
  return undefined
}

export function calculateCost(model: string, usage: ChatUsage, provider?: ProviderName): CostEstimate {
  const pricing = PRICING[model] || PRICING[fuzzyMatch(model) || ''] || { input: 0, output: 0 }
  const inputCost = (usage.prompt_tokens / 1_000_000) * pricing.input
  const outputCost = (usage.completion_tokens / 1_000_000) * pricing.output

  return {
    inputTokens: usage.prompt_tokens,
    outputTokens: usage.completion_tokens,
    inputCost: Math.round(inputCost * 1_000_000) / 1_000_000,
    outputCost: Math.round(outputCost * 1_000_000) / 1_000_000,
    totalCost: Math.round((inputCost + outputCost) * 1_000_000) / 1_000_000,
    model,
    provider: provider || 'custom',
  }
}

/** Rough token estimation for budget pre-check */
export function estimateTokens(text: string): number {
  // CJK: ~1.5 chars per token, Latin: ~4 chars per token
  const cjkChars = (text.match(/[\u4e00-\u9fff\u3400-\u4dbf]/g) || []).length
  const otherChars = text.length - cjkChars
  return Math.ceil(cjkChars / 1.5 + otherChars / 4)
}
