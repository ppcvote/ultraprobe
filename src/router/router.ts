/**
 * ultraprobe — Smart Router
 * Multi-provider routing with fallback chain
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { RouterConfig, ProviderConfig, ChatRequest, ChatResponse, ProviderName } from '../types.js'
import { ADAPTERS } from './providers.js'
import { calculateCost } from './cost.js'

/** 4xx responses that a retry cannot fix. 408, 409, 425 and 429 are transient. */
function isPermanent(status: number): boolean {
  return status >= 400 && status < 500 && ![408, 409, 425, 429].includes(status)
}

export async function routeRequest(
  request: ChatRequest,
  config: RouterConfig,
): Promise<ChatResponse> {
  // The reply is read as one JSON body: a stream would be sent, billed, then fail to parse.
  if (request.stream) {
    throw new Error('routeRequest() does not support stream: true. Send the request without it.')
  }
  const providers = selectProviders(request.model, config)
  const errors: Error[] = []

  // A provider answered 200 but the reply could not be used: it may already have billed
  // the call, so neither a retry nor the next provider gets it.
  let answered = false
  for (const provider of providers) {
    if (answered) break
    const adapter = ADAPTERS[provider.name] || ADAPTERS.custom
    const retries = config.retries ?? 1
    const retryDelay = config.retryDelay ?? 1000

    for (let attempt = 0; attempt <= retries; attempt++) {
      try {
        const { url, headers, body } = adapter.buildRequest(request, provider)
        const startMs = Date.now()

        const resp = await fetch(url, {
          method: 'POST',
          headers,
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(provider.timeout ?? 30000),
        })

        if (!resp.ok) {
          const errBody = await resp.text().catch(() => '')
          if (isPermanent(resp.status)) {
            // Bad request, bad key, no access, unknown model: a retry of the same
            // call cannot succeed. Move on to the next provider, if there is one.
            errors.push(new Error(`${provider.name}: HTTP ${resp.status} — ${errBody.slice(0, 200)}`))
            break
          }
          throw new Error(`${provider.name}: HTTP ${resp.status}`)
        }

        answered = true
        const raw = await resp.json().catch((err: Error) => {
          throw new Error(`${provider.name}: unreadable response — ${err.message}`)
        })
        const latencyMs = Date.now() - startMs
        const { choices, usage } = adapter.parseResponse(raw, request.model)
        const cost = calculateCost(request.model, usage, provider.name)

        return {
          id: `guard-${Date.now()}`,
          object: 'chat.completion',
          created: Math.floor(Date.now() / 1000),
          model: request.model,
          choices,
          usage,
          _guard: {
            provider: provider.name,
            pii: null,
            defense: null,
            cost,
            latencyMs,
          },
        }
      } catch (err) {
        errors.push(err instanceof Error ? err : new Error(String(err)))
        // The provider accepted the call and may bill it: do not repeat it anywhere.
        if (answered) break
        if (attempt < retries) {
          await new Promise(r => setTimeout(r, retryDelay * Math.pow(2, attempt)))
        }
      }
    }

    // Retries exhausted, or no point in retrying, for this provider
    if (!config.fallback) break
  }

  throw new Error(`All providers failed: ${errors.map(e => e.message).join('; ')}`)
}

function selectProviders(model: string, config: RouterConfig): ProviderConfig[] {
  const { providers, strategy = 'priority' } = config

  if (typeof strategy === 'function') {
    const selected = strategy(model, providers)
    return [selected, ...providers.filter(p => p !== selected)]
  }

  switch (strategy) {
    case 'priority':
      return providers
    case 'round-robin': {
      const idx = Date.now() % providers.length
      return [...providers.slice(idx), ...providers.slice(0, idx)]
    }
    case 'cost':
      return [...providers].sort((a, b) => {
        const order: Record<ProviderName, number> = { gemini: 0, openai: 1, anthropic: 2, custom: 3 }
        return (order[a.name] ?? 9) - (order[b.name] ?? 9)
      })
    case 'latency':
      return providers
    default:
      return providers
  }
}
