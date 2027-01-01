import { parseManifest, type DeclaredDep } from '../supply/deps-manifest.js'
import { item, type Item } from './inventory.js'

const sdk = new Set([
  'openai', 'anthropic', '@anthropic-ai/sdk', '@anthropic-ai/claude-agent-sdk',
  '@openai/agents', 'openai-agents', '@azure/openai', '@aws-sdk/client-bedrock-runtime',
  '@google/generative-ai', '@google/genai', '@google-cloud/vertexai', 'google-generativeai',
  'google-genai', 'google-cloud-aiplatform', 'ai', 'langchain', 'langgraph', 'llama-index',
  'llamaindex', 'cohere', 'cohere-ai', 'groq', 'groq-sdk', 'mistralai', '@mistralai/mistralai',
  'ollama', 'litellm', 'transformers', '@huggingface/inference', '@huggingface/transformers',
  'huggingface-hub', 'sentence-transformers', 'replicate', 'tiktoken', 'vllm',
  'autogen-agentchat', 'crewai', '@modelcontextprotocol/sdk', 'mcp', 'fastmcp',
])
const vector = new Set([
  'pinecone', 'pinecone-client', '@pinecone-database/pinecone', 'chromadb', 'chromadb-client',
  'qdrant-client', '@qdrant/js-client-rest', '@qdrant/js-client-grpc', 'weaviate-client',
  'weaviate-ts-client', 'pymilvus', '@zilliz/milvus2-sdk-node', 'faiss-cpu', 'faiss-gpu',
  'faiss-node', 'pgvector', 'lancedb', '@lancedb/lancedb', 'vecs', 'sqlite-vec',
])

function packageKind(name: string, ecosystem: string) {
  if (!/^(?:@[\w.-]+\/)?[\w.-]{1,128}$/.test(name)) return
  if (vector.has(name)) return 'vector-db'
  if (name === 'ai' && ecosystem !== 'npm') return
  if (sdk.has(name) || /^(?:@ai-sdk\/|@langchain\/|langchain-|llama-index-)/.test(name)) return 'sdk'
}

export function importedPackage(file: string, line: number, spec: string, python: boolean): Item | undefined {
  const ecosystem = python ? 'pypi' : 'npm'
  let name = spec.split('/').slice(0, spec.startsWith('@') ? 2 : 1).join('/')
  if (python) {
    name = spec.split('.')[0].replace(/_/g, '-')
    if (spec === 'google.generativeai') name = 'google-generativeai'
    if (spec === 'google.genai') name = 'google-genai'
    if (name === 'weaviate') name = 'weaviate-client'
  }
  const kind = packageKind(name, ecosystem)
  if (kind) return item(kind, name, file, line, { ecosystem, confidence: 'low' })
}

// Index actual JSON keys, ignoring strings in comments, scripts and other fields.
// Keep original newlines, including those inside JSONC block comments.
export function jsonKeys(text: string): Map<string, number[]> {
  const lines = new Map<string, number[]>()
  const stack: string[] = []
  let parent = ''
  let line = 1
  const parts = /\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\])*"|[{}\[\]\n]/g
  for (const match of text.matchAll(parts)) {
    const token = match[0]
    if (token.startsWith('/')) {
      for (const ch of token) if (ch === '\n') line++
    } else if (token === '\n') line++
    else if (token === '{' || token === '[') {
      stack.push(parent)
      parent = ''
    } else if (token === '}' || token === ']') stack.pop()
    else {
      let end = match.index! + token.length
      while (end < text.length && /\s/.test(text[end])) end++
      if (text[end] !== ':') continue
      parent = JSON.parse(token) as string
      const container = stack.at(-1) ?? ''
      if (container && !/^(?:packages|dependencies|devDependencies|optionalDependencies|peerDependencies|servers|mcpServers)$/.test(container)) continue
      const key = container === 'packages' ? parent.split('node_modules/').at(-1)! : parent
      const id = container + ':' + key
      const list = lines.get(id) ?? []
      list.push(line)
      lines.set(id, list)
    }
  }
  return lines
}

function manifestLines(file: string, text: string) {
  const lines = new Map<string, number[]>()
  function add(key: string, line: number) {
    const list = lines.get(key) ?? []
    list.push(line)
    lines.set(key, list)
  }
  if (file.endsWith('.json')) {
    const keys = jsonKeys(text)
    for (const section of ['packages', 'dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      for (const [id, locations] of keys) {
        if (id.startsWith(section + ':')) {
          for (const line of locations) add(id.slice(section.length + 1), line)
        }
      }
    }
    if (!text.includes('npm:')) return lines
  }
  let pnpmSection = ''
  let inDependencies = false
  for (const [i, raw] of text.split('\n').entries()) {
    if (file.endsWith('.json')) {
      for (const match of raw.matchAll(/"(npm:[^"]+)"/g)) add(match[1], i + 1)
      continue
    }
    const line = raw.trim()
    if (file.endsWith('pnpm-lock.yaml')) {
      if (/^\S/.test(raw)) pnpmSection = line
      if (!(pnpmSection === 'packages:' && /^  \S/.test(raw)) &&
        !(pnpmSection === 'importers:' && /^ {6}\S/.test(raw))) continue
    } else if (file.endsWith('yarn.lock') && !/^\S/.test(raw)) continue
    else if (/(?:uv|poetry)\.lock$/.test(file) && !/^name\s*=/.test(line)) continue
    else if (file.endsWith('pyproject.toml')) {
      if (line.startsWith('[')) inDependencies = /^\[(?:project\.optional-dependencies|tool\.poetry\.dependencies)\]/.test(line)
      if (/^dependencies\s*=/.test(line)) inDependencies = true
      if (!inDependencies) continue
    }
    for (const m of line.matchAll(/(?:^|["'\s/])((?:@[\w.-]+\/)?[\w.-]+)(?=$|["'\s:@=<>~!^\[])/g)) {
      add(m[1].toLowerCase(), i + 1)
    }
  }
  return lines
}

function versionOf(dep: DeclaredDep): string | undefined {
  let version = dep.pinned ?? dep.spec
  if (!dep.pinned && dep.ecosystem === 'pypi') {
    version = version.split(';')[0].slice(dep.name.length).replace(/^\[[^\]]*\]/, '').trim()
  }
  if (version.startsWith('npm:')) version = version.slice(4 + dep.name.length + 1)
  return /^[\w.+*^~<>=,!| -]{1,100}$/.test(version) ? version : undefined
}

export function packagesIn(file: string, text: string): Item[] {
  if (file.endsWith('.json')) {
    const parsed = JSON.parse(text)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid manifest')
  } else {
    text = text.replace(/#[^\n]*/g, '')
    // The supply reader expects block entries. An empty mapping also has no children.
    if (file.endsWith('pnpm-lock.yaml')) text = text.replace(/^([ ]{2}\S+):[ \t]*\{\}[ \t]*$/gm, '$1:')
  }
  const deps = parseManifest(file, text)
  if (deps.some(d => d.skip === 'lockfile')) throw new Error('Invalid lockfile')
  const lines = manifestLines(file, text)
  const out: Item[] = []
  const positions = new Map<string, number>()
  for (const dep of deps) {
    if (dep.skip) continue
    const name = dep.ecosystem === 'pypi' ? dep.name.toLowerCase().replace(/[_.-]+/g, '-') : dep.name
    const kind = packageKind(name, dep.ecosystem)
    if (!kind) continue
    const version = versionOf(dep)
    const key = dep.spec.startsWith('npm:') ? dep.spec : dep.name.toLowerCase()
    const offset = positions.get(key) ?? 0
    positions.set(key, offset + 1)
    const line = lines.get(key)?.[offset]
    if (!line) continue
    out.push(item(kind, name, file, line, { ecosystem: dep.ecosystem, version }))
  }
  return out
}
