import { item, type Item } from './inventory.js'
import { importedPackage } from './packages.js'

const families: [RegExp, string][] = [
  [/^(?:gpt-\d|chatgpt-|o[134](?:-|$)|text-embedding-(?:ada|3)|whisper-|dall-e-|codex-)/i, 'OpenAI'],
  [/^claude-(?:\d|haiku|opus|sonnet|instant)/i, 'Anthropic'],
  [/^(?:gemini-|gemma[-\d]|text-bison|textembedding-gecko)/i, 'Google'],
  [/^(?:meta-)?llama[-.\d:]/i, 'Meta'],
  [/^(?:mistral|mixtral|codestral)(?:[-.\d:]|$)/i, 'Mistral AI'],
  [/^deepseek[-.]/i, 'DeepSeek'],
  [/^qwen[-.\d:]/i, 'Alibaba'],
  [/^grok[-\d]/i, 'xAI'],
  [/^(?:command-r|embed-(?:english|multilingual))/i, 'Cohere'],
]

const hosts = new Map([
  ['api.openai.com', 'OpenAI'], ['api.anthropic.com', 'Anthropic'],
  ['generativelanguage.googleapis.com', 'Google'], ['openrouter.ai', 'OpenRouter'],
  ['api.mistral.ai', 'Mistral AI'], ['api.deepseek.com', 'DeepSeek'],
  ['api.cohere.com', 'Cohere'], ['api.groq.com', 'Groq'], ['api.x.ai', 'xAI'],
])
const routes = new Map([...hosts.values()].map(name => [name.toLowerCase(), name]))

export function destination(url?: string): string {
  if (url) {
    try {
      const parsed = new URL(url)
      if (parsed.protocol === 'https:') return hosts.get(parsed.hostname) ?? 'unknown'
    } catch { /* A template or relative URL has no known host. */ }
  }
  return 'unknown'
}

interface Token { value: string; line: number; literal: boolean }

// Keep quoted text atomic so embedded examples cannot become assignments.
// Discard comments and Python docstrings while preserving physical lines.
function* tokens(text: string, js: boolean, python: boolean): Generator<Token> {
  let line = 1
  let pos = 0
  const word = /[\w$.-]+/y
  while (pos < text.length) {
    const start = pos
    const ch = text[pos++]
    if (ch === '\n') line++
    if (/\s/.test(ch)) continue
    if ((!js && ch === '#') || (!python && text.startsWith('//', start))) {
      const end = text.indexOf('\n', pos)
      if (end < 0) return
      pos = end
      continue
    }
    if (!python && text.startsWith('/*', start)) {
      const end = text.indexOf('*/', pos + 1)
      if (end < 0) return
      while (pos < end + 2) if (text[pos++] === '\n') line++
      continue
    }
    const first = line
    if (ch === '"' || ch === "'" || ch === '\x60') {
      const delim = !js && text.startsWith(ch.repeat(3), start) ? ch.repeat(3) : ch
      pos = start + delim.length
      while (pos < text.length && !text.startsWith(delim, pos)) {
        if (text[pos] === '\\' && pos + 1 < text.length) pos++
        if (text[pos++] === '\n') line++
      }
      if (pos >= text.length) return
      const value = delim.length === 1 ? text.slice(start + 1, pos) : ''
      pos += delim.length
      yield { value, line: first, literal: true }
      continue
    }
    word.lastIndex = start
    const match = word.exec(text)
    if (match) pos = word.lastIndex
    yield { value: match?.[0] ?? ch, line, literal: false }
  }
}

const field = /^(?:(?:openai|anthropic|gemini|google|llm|ai|chat|embedding)_?)?model(?:_?(?:name|id))?$/i
const factories = /^(?:openai|anthropic|google|mistral|cohere|ollama|(?:genai\.)?GenerativeModel|ChatOpenAI|ChatAnthropic|(?:AutoModel\w*\.)?from_pretrained)$/
const identifier = /^[a-z0-9][a-z0-9._:/-]{0,159}$/i

interface Scope {
  models: Item[]
  endpoint?: string
  route?: string
}

function finish(scope: Scope) {
  for (const model of scope.models) model.destination = scope.endpoint ?? scope.route ?? 'unknown'
}

export function sourceItems(file: string, text: string): Item[] {
  const js = /\.[cm]?[jt]sx?$/i.test(file)
  const python = file.endsWith('.py')
  const config = !js && !python
  const found: Item[] = []
  const parents: Scope[] = []
  let scope: Scope = { models: [] }
  let key: Token | undefined
  let op: Token | undefined
  for (const token of tokens(text, js, python)) {
    const { value, literal, line } = token
    if (!config && op && !op.literal) {
      const direct = op.value === 'from' || op.value === 'import'
      const called = op.value === '(' && key && !key.literal && ['require', 'import'].includes(key.value)
      if ((js && literal && (direct || called)) || (python && !literal && direct && op.line === line)) {
        const pkg = importedPackage(file, line, value, python)
        if (pkg) found.push(pkg)
      }
    }
    if (key && op && !op.literal) {
      const assignment = op.value === ':' || op.value === '='
      const factory = !config && !key.literal && op.value === '(' && factories.test(key.value)
      if ((literal || config) && (assignment && field.test(key.value) || factory) && identifier.test(value)) {
        const name = value.split('/').at(-1)!
        const provider = families.find(([pattern]) => pattern.test(name))?.[1]
        // A generic "model" field alone could describe a vehicle or a database record.
        if (provider || factory || /^(?:openai|anthropic|gemini|llm|embedding)_/i.test(key.value)) {
          const model = item('model', value, file, line, {
            provider: provider ?? 'unknown',
            confidence: !provider ? 'low' : config ? 'medium' : 'high',
          })
          found.push(model)
          if (parents.length && assignment && (op.value === ':' || python)) scope.models.push(model)
        }
      }
      // A custom endpoint overrides a named API route, even if the host is unknown.
      if (parents.length && assignment && (op.value === ':' || python)) {
        if (/^(?:base_?url|api_?base|endpoint)$/i.test(key.value)) scope.endpoint = destination(literal ? value : undefined)
        if (/^api_?provider$/i.test(key.value)) scope.route = literal ? routes.get(value.toLowerCase()) : undefined
      }
    }
    if (!literal && ['(', '{', '['].includes(value)) {
      parents.push(scope)
      scope = { models: [] }
    } else if (!literal && [')', '}', ']'].includes(value)) {
      finish(scope)
      scope = parents.pop() ?? { models: [] }
    }
    key = op
    op = token
  }
  return found
}
