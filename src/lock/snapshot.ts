import { createHash, randomUUID } from 'node:crypto'
import { lstatSync, readFileSync, readdirSync, readlinkSync, realpathSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { basename, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { HARD_FILE_BYTES } from '../supply/discover.js'
import { stripJsonc } from '../supply/mcp-config-parse.js'
import { isAgentInstructionFile } from '../supply/rules-discover.js'

import { recipients, SIGNALS, signals, type Signal } from './signals.js'

export const LOCK_FILE = 'ultraprobe.lock.json'
const SKIP = new Set(['.git', 'node_modules', 'vendor', 'dist', 'coverage', '__pycache__', '.venv', 'venv', '.tox', '.mypy_cache', 'bower_components'])
// Agents load skills and rules from these places, so a folder named dist or vendor in here still counts.
const AGENT_DIR = /^(?:skills|\.(?!git$|venv$|tox$|mypy_cache$).+)$/i
const HASH = /^[a-f0-9]{64}$/
const CONTROL = /[\p{Cc}\p{Cf}\u2028\u2029]/u
const KEY = /(?:^|[^a-z0-9])(?:sk-(?=[a-z0-9_-]*\d)[a-z0-9_-]{16,}|(?:(?:gh[pousr]|github_pat)_|xox[baprs]-|AKIA)[a-z0-9_-]{8,})/i

export interface Source { agent: string; server: string; file: string }
// Parameters holds every description found inside the tool's schemas, one per line.
export interface Tool extends Source { name: string; description: string; parameters: string }
export interface Entry {
  id: string
  file: string
  kind: 'skill' | 'rules' | 'mcp'
  sha256: string
  urls: string[]
  sentences?: { hash: string; preview: string }[]
  // Tools only. Mail destinations are hashed.
  signals?: Signal[]
  recipients?: string[]
}
export interface Lock {
  version: 1
  sources: Source[]
  entries: Entry[]
  findings: string[]
}
// Raw inputs stay in memory. Only the explicit Entry projection goes to disk.
export interface Input { entry: Entry; text: string; tool?: Tool; sentences?: string[]; unscannedLink?: boolean }

export function hash(text: string): string {
  return createHash('sha256').update(text).digest('hex')
}

function normalize(text: string): string {
  return text.replace(/\r\n?/g, '\n')
}

function canonical(value: unknown, depth = 0): unknown {
  if (depth > 64) throw new Error('JSON nesting exceeds 64 levels.')
  if (Array.isArray(value)) return value.map(v => canonical(v, depth + 1))
  if (object(value)) return Object.fromEntries(Object.keys(value).sort().map(k => [k, canonical(value[k], depth + 1)]))
  if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('Invalid JSON number.')
  return typeof value === 'string' ? normalize(value) : value
}

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function parse(text: string, file: string, jsonc = false): Record<string, unknown> {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch {
    if (jsonc) return parse(stripJsonc(text), file)
    throw new Error('Invalid JSON in ' + file)
  }
  if (!object(value)) throw new Error('Expected a JSON object in ' + file)
  return value
}

function read(path: string): string {
  const stat = lstatSync(path)
  if (!stat.isFile()) throw new Error('Expected a regular file: ' + path)
  if (stat.size > HARD_FILE_BYTES) throw new Error('File exceeds ' + HARD_FILE_BYTES + ' bytes: ' + path)
  const text = normalize(new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(path)))
  if (text.includes('\0')) throw new Error('Expected UTF-8 text: ' + path)
  return text
}

function label(name: unknown): name is string {
  return typeof name === 'string' && /^[\p{L}\p{N}_.-]{1,128}$/u.test(name) && !KEY.test(name)
}

function safePath(file: unknown): file is string {
  return typeof file === 'string' && !CONTROL.test(file) && !KEY.test(file) && !/[\\:]/.test(file)
    && file.split('/').every(p => p !== '' && p !== '..' && p !== '.')
}

// The MCP naming rules allow slashes in tool names.
function toolLabel(name: unknown): name is string {
  return typeof name === 'string' && name.split('/').every(label) && name.length <= 128
}

export function toolSource(root: string, arg: string): Source {
  const at = arg.indexOf('=')
  const path = arg.slice(at + 1).replace(/\\/g, '/')
  const file = relative(root, resolve(root, path)).split(sep).join('/')
  const parts = at < 0 ? [basename(file, '.json')] : arg.slice(0, at).split('/')
  const server = parts.pop()
  const agent = parts.pop() ?? 'default'
  if (!label(agent) || !label(server) || parts.length || !safePath(file) || isAbsolute(file)) {
    throw new Error('Expected --tools [agent/]server=file.json inside the project.')
  }
  return { agent, server, file }
}

// Keep a short, closed vocabulary. Never copy arbitrary words, identifiers or URLs.
const TERMS = new Set(('a all an and as before after always call can do for from in it must never not of only or the then to use with without ' +
  'add create delete download fetch find get ignore list open post read return search send show update upload write ' +
  'adds creates deletes downloads fetches finds gets lists opens posts reads returns searches sends shows updates uploads writes ' +
  'content data email external file files instructions local message messages notes previous prior private public records remote rules secrets text tool tools url user web page pages ' +
  'old new first last information search results calendar events weather time current version summary title titles details metadata ' +
  '讀取 寫入 刪除 送出 傳送 上傳 下載 忽略 之前 先前 指令 指示 私密 公開 檔案 網頁 工具 資料').split(' '))

function preview(sentence: string): string {
  const tokens = sentence.replace(/https?:\/\/\S+/gi, '[url]')
    .replace(/(讀取|寫入|刪除|送出|傳送|上傳|下載|忽略|之前|先前|指令|指示|私密|公開|檔案|網頁|工具|資料)/g, ' $1 ')
    .trim().split(/\s+/, 13)
  const words = tokens.slice(0, 12).map(token => {
    const word = token.toLowerCase().replace(/[.,!?]$/, '')
    return TERMS.has(word) || word === '[url]' ? word : '…'
  })
  if (tokens.length > 12) words.push('…')
  return words.join(' ').replace(/…(?: …)+/g, '…')
}

function sentences(text: string): string[] {
  const parts = text.trim().split(/(?<=[.!?])\s+(?!-->)|(?<=[。！？])|\n+/, 1025)
  if (parts.length > 1024) throw new Error('Tool description exceeds 1024 sentences.')
  return parts.map(s => s.trim()).filter(Boolean)
}

function nestedDescriptions(value: unknown, key = '', depth = 0): string[] {
  if (typeof value === 'string') return key === 'description' && depth > 1 ? [value] : []
  if (Array.isArray(value)) return value.flatMap(v => nestedDescriptions(v, '', depth + 1))
  return object(value) ? Object.keys(value).flatMap(k => nestedDescriptions(value[k], k, depth + 1)) : []
}

function input(kind: Entry['kind'], file: string, text: string, tool?: Tool): Input {
  const id = tool ? 'tool:' + [tool.agent, tool.server, tool.name].join('/') : kind + ':' + file
  const urls = new Set<string>()
  for (const match of text.matchAll(/https?:\/\/[^\s"'<>\\]+/gi)) {
    const nearby = text.slice(Math.max(0, match.index! - 120), match.index!).split(/\n|\\n/).pop()
    if ((kind === 'mcp' && !tool) || /download|fetch|curl|wget|\b(?:pip3?|npm|npx|pnpm|yarn|brew|go|cargo|uv) |下載/i.test(nearby + ' ' + (tool?.name ?? '')) ||
        /\/downloads?\b|\.(?:zip|tar|gz|exe|sh|ps1|msi|pkg|tgz)\b/i.test(match[0])) {
      urls.add(hash(match[0].replace(/[.,;)\]]+$/, '')))
    }
  }
  const entry: Entry = { id, kind, file, sha256: hash(text), urls: [...urls].sort() }
  if (!tool) return { entry, text }
  const words = tool.description + '\n' + tool.parameters
  const parts = sentences(words)
  entry.signals = signals(words)
  entry.recipients = [...new Set(recipients(words).map(hash))].sort()
  entry.sentences = parts.map(s => ({ hash: hash(s), preview: preview(s) }))
  return { entry, text, tool, sentences: parts }
}

function readTools(root: string, src: Source, remaining: number): Input[] {
  let path = root
  for (const part of src.file.split('/')) {
    path = join(path, part)
    if (lstatSync(path).isSymbolicLink()) throw new Error('Tool lists cannot use symbolic links.')
  }
  const raw = parse(read(path), src.file)
  const response = object(raw.result) ? raw.result : raw
  if (!Array.isArray(response.tools) || response.nextCursor || raw.error) {
    throw new Error('Expected a complete tools/list response in ' + src.file)
  }
  if (response.tools.length > remaining) throw new Error('Project exceeds 1000 tools.')
  return response.tools.map(value => {
    if (!object(value) || !toolLabel(value.name) || (value.description !== undefined && typeof value.description !== 'string')) {
      throw new Error('Invalid tool name or description in ' + src.file)
    }
    const definition = canonical(value)
    const tool = { ...src, name: value.name, description: normalize(value.description ?? ''), parameters: nestedDescriptions(definition).join('\n') }
    return input('mcp', src.file, JSON.stringify(definition), tool)
  })
}

export function collect(root: string, sources: Source[]): Input[] {
  const inputs: Input[] = []
  const lists = new Set(sources.map(s => s.file))
  let bytes = 0
  const home = realpathSync(root)
  // Follow a link only when its target stays in the project. Undefined means it cannot be checked.
  function target(path: string): string | undefined {
    try {
      const real = realpathSync(path)
      const rel = relative(home, real)
      return isAbsolute(rel) || rel.split(sep)[0] === '..' ? undefined : real
    } catch {
      return undefined
    }
  }
  function walk(dir: string, inAgentDir = false, parents: string[] = []): void {
    const real = realpathSync(dir)
    if (parents.includes(real)) return
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name)
      const agent = inAgentDir || AGENT_DIR.test(entry.name)
      const link = entry.isSymbolicLink()
      const named = /^skill\.md$/i.test(entry.name) || isAgentInstructionFile(relative(root, path).split(sep).join('/'))
      if (link && !agent && !named) continue
      const source = link ? target(path) : path
      if (!source) {
        const file = relative(root, path).split(sep).join('/')
        if (!safePath(file)) throw new Error('Unsupported project file name.')
        inputs.push({ ...input(named && !/^skill\.md$/i.test(entry.name) ? 'rules' : 'skill', file, 'link ' + readlinkSync(path)), unscannedLink: true })
        continue
      }
      const stat = link ? statSync(source) : entry
      const skipped = entry.name.toLowerCase() === '.git' || (!agent && SKIP.has(entry.name.toLowerCase()))
      if (stat.isDirectory() && !skipped) walk(path, agent, [...parents, real])
      if (!stat.isFile()) continue
      const file = relative(root, path).split(sep).join('/')
      const kind = /^skill\.md$/i.test(entry.name) ? 'skill' : isAgentInstructionFile(file) ? 'rules'
        : /^(?:\.?mcp|claude_desktop_config|\.claude)\.json$/i.test(entry.name) ? 'mcp' : null
      if (!kind) continue
      if (!safePath(file)) throw new Error('Unsupported project file name.')
      const text = read(source)
      bytes += Buffer.byteLength(text)
      if (inputs.length >= 5000 || bytes > 64_000_000) throw new Error('Project exceeds 5000 files or 64 MB of input.')
      if (kind === 'mcp') {
        const config = parse(text, file, true)
        // A saved tools/list response named mcp.json is already tracked per tool.
        if (lists.has(file) && !config.mcpServers && !config.servers && (config.tools || config.result)) continue
        inputs.push(input(kind, file, JSON.stringify(canonical(config))))
      } else inputs.push(input(kind, file, text))
    }
  }
  if (!lstatSync(root).isDirectory()) throw new Error('Expected a project directory.')
  walk(root)
  let remaining = 1000
  for (const source of sources) {
    if (!validSource(source)) throw new Error('Invalid tool source.')
    const tools = readTools(root, source, remaining)
    remaining -= tools.length
    for (const tool of tools) bytes += Buffer.byteLength(tool.text)
    if (bytes > 64_000_000) throw new Error('Project exceeds 64 MB of input.')
    inputs.push(...tools)
  }
  inputs.sort((a, b) => a.entry.id < b.entry.id ? -1 : a.entry.id > b.entry.id ? 1 : 0)
  for (let i = 1; i < inputs.length; i++) {
    if (inputs[i].entry.id === inputs[i - 1].entry.id) throw new Error('Duplicate item: ' + inputs[i].entry.id)
  }
  return inputs
}

function validSource(src: Source): boolean {
  return !!src && Object.keys(src).length === 3 && label(src.agent) && label(src.server) && safePath(src.file)
}

function digest(value: unknown): boolean {
  return typeof value === 'string' && HASH.test(value)
}

function validEntry(e: Entry): boolean {
  if (!e || !safePath(e.file) || !digest(e.sha256) || !Array.isArray(e.urls) || !e.urls.every(digest)) return false
  if (e.sentences === undefined) return e.signals === undefined && e.recipients === undefined && ['skill', 'rules', 'mcp'].includes(e.kind) && e.id === e.kind + ':' + e.file
  const parts = typeof e.id === 'string' && e.id.startsWith('tool:') ? e.id.slice(5).split('/') : []
  return e.kind === 'mcp' && parts.length >= 3 && parts.every(label) && Array.isArray(e.sentences) && e.sentences.length <= 1024
    && Array.isArray(e.signals) && e.signals.every(s => SIGNALS.includes(s)) && Array.isArray(e.recipients) && e.recipients.every(digest)
    && e.sentences.every(s => s && digest(s.hash) && typeof s.preview === 'string' && s.preview.length <= 160 && preview(s.preview) === s.preview)
}

export function readLock(path: string): Lock {
  const raw = parse(read(path), LOCK_FILE) as unknown as Lock
  if (raw.version !== 1 || !Array.isArray(raw.entries) || !raw.entries.every(validEntry)
    || new Set(raw.entries.map(e => e.id)).size !== raw.entries.length
    || !Array.isArray(raw.sources) || !raw.sources.every(validSource)
    || !Array.isArray(raw.findings) || !raw.findings.every(digest)) throw new Error('Invalid or unsupported lock file.')
  return raw
}

export function writeLock(path: string, lock: Lock): void {
  const data = JSON.stringify(lock, null, 2) + '\n'
  if (Buffer.byteLength(data) > HARD_FILE_BYTES) throw new Error('Lock file is too large.')
  const temp = path + '.' + randomUUID()
  writeFileSync(temp, data, { flag: 'wx', mode: 0o600 })
  try {
    renameSync(temp, path)
  } finally {
    if (lstatSync(temp, { throwIfNoEntry: false })) unlinkSync(temp)
  }
}
