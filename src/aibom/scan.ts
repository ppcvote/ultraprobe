import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { isManifestPath, isSkippedDir } from '../supply/deps-manifest.js'
import { isCappedLockfilePath } from '../supply/deps-lockfiles.js'
import { MAX_FILE_BYTES, HARD_FILE_BYTES } from '../supply/discover.js'
import { MAX_MCP_CONFIG_BYTES, parseMcpConfigDocument, stripJsonc } from '../supply/mcp-config-parse.js'
import { isAgentInstructionFile } from '../supply/rules-discover.js'
import { type Inventory, item, type Item } from './inventory.js'
import { sourceItems, destination } from './models.js'
import { jsonKeys, packagesIn } from './packages.js'

function classify(file: string) {
  const name = basename(file)
  if (isManifestPath(file)) return 'manifest'
  if (/^skill\.md$/i.test(name)) return 'skill'
  if (isAgentInstructionFile(file)) return 'instruction'
  if (/^(?:\.?mcp|claude_desktop_config|\.claude)\.jsonc?$/i.test(name)) return 'mcp'
  if (/^(?:readme|changelog|license|contributing)\b|^\.env\.(?:example|sample|template)$/i.test(name)) return
  if (/\.prompt$/i.test(name) || (
    /(?:^|\/)prompts?\/|(?:^|[._-])prompts?(?:[._-]|$)/i.test(file) &&
    /\.(?:md|txt|json|ya?ml|jinja2?|hbs|tmpl)$/i.test(name)
  )) return 'prompt'
  if (/\.[cm]?[jt]sx?$|\.py$/i.test(name) && !/\.min\.js$|\.d\.ts$/i.test(name)) return 'source'
  if (/^(?:\.?env(?:\..+)?|(?:[\w.-]*[.-])?(?:config|settings|models?|llm|ai|openai|litellm|application)\.(?:toml|jsonc?|ya?ml))$/i.test(name)) return 'config'
}

function serversIn(file: string, text: string): Item[] {
  const { servers } = parseMcpConfigDocument(text, file)
  const keys = jsonKeys(text)
  const items: Item[] = []
  for (const server of servers) {
    if (!server.name.trim() || !(server.command?.trim() || server.url?.trim())) continue
    const section = server.scope === 'workspace' ? 'servers' : 'mcpServers'
    const line = keys.get(section + ':' + server.name)?.[0] ?? keys.get(':' + server.name)?.[0]
    if (line) items.push(item('mcp', server.name, file, line, { destination: destination(server.url) }))
  }
  return items
}

function inspect(file: string, type: ReturnType<typeof classify>, text: string): Item[] {
  if (type === 'manifest') return packagesIn(file, text)
  if (type === 'mcp') return serversIn(file, text)
  if (type === 'config' || type === 'source') {
    if (file.endsWith('.json')) JSON.parse(text)
    if (file.endsWith('.jsonc')) JSON.parse(stripJsonc(text))
    if (/\.ya?ml$/i.test(file)) {
      // Examples in multiline descriptions and prompt bodies are prose.
      let block = -1
      text = text.split('\n').map(line => {
        const indent = line.search(/\S/)
        if (indent < 0 || indent > block && block >= 0) return ''
        block = /:\s*[|>][-+\d]*\s*(?:#.*)?$/.test(line) ? indent : -1
        return line
      }).join('\n')
    }
    return sourceItems(file, text)
  }
  if (!type || !text.trim()) return []
  if (type === 'skill' && text.startsWith('---\n')) {
    const end = text.indexOf('\n---', 4)
    const name = end > 0 && /^name:[ \t]*["']?([\w.-]+)["']?[ \t]*$/m.exec(text.slice(0, end))
    if (name) return [item('skill', name[1], file, text.slice(0, name.index).split('\n').length)]
  }
  const line = text.slice(0, text.search(/\S/)).split('\n').length
  return [item(type, basename(file), file, line, { confidence: type === 'prompt' ? 'medium' : 'high' })]
}

export function scanAibom(path: string): Inventory {
  const root = resolve(path)
  const stat = lstatSync(root, { throwIfNoEntry: false })
  if (!stat || (!stat.isFile() && !stat.isDirectory())) throw new Error('Expected a local file or directory.')
  const result: Inventory = { items: [], skipped: [] }

  function read(abs: string, file: string) {
    const type = classify(file)
    if (!type) return
    const limit = isCappedLockfilePath(file) ? HARD_FILE_BYTES :
      type === 'mcp' ? MAX_MCP_CONFIG_BYTES : MAX_FILE_BYTES
    let text: string
    try {
      const meta = lstatSync(abs)
      if (!meta.isFile()) return
      if (meta.size > limit) {
        result.skipped.push({ file, reason: 'size' })
        return
      }
      text = readFileSync(abs, 'utf8').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n')
    } catch {
      result.skipped.push({ file, reason: 'read' })
      return
    }
    try {
      if (text.includes('\0')) throw new Error('Binary file')
      const seen = new Set<string>()
      for (const entry of inspect(file, type, text)) {
        const key = JSON.stringify(entry)
        if (!seen.has(key)) result.items.push(entry)
        seen.add(key)
      }
    } catch {
      result.skipped.push({ file, reason: 'invalid' })
    }
  }

  // Process one candidate at a time. Supply discovery groups sibling files by
  // artifact, which would retain source bodies and omit several lock formats.
  function walk(dir: string, prefix: string) {
    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch {
      if (!prefix) throw new Error('Cannot read the scan directory.')
      result.skipped.push({ file: prefix, reason: 'read' })
      return
    }
    entries.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)
    for (const entry of entries) {
      const file = prefix + entry.name
      const abs = join(dir, entry.name)
      if (entry.isFile()) read(abs, file)
      if (entry.isDirectory() && !entry.isSymbolicLink() && !isSkippedDir(entry.name.toLowerCase())
        && !['vendor', 'build', '.next'].includes(entry.name)) walk(abs, file + '/')
    }
  }
  if (stat.isFile()) read(root, basename(root))
  else walk(root, '')
  // A manifest has stronger evidence than an import and can supply a version.
  const declared = new Set(result.items.filter(i => i.ecosystem && i.confidence === 'high')
    .map(i => i.ecosystem + ':' + i.name))
  result.items = result.items.filter(i => !i.ecosystem || i.confidence !== 'low' || !declared.has(i.ecosystem + ':' + i.name))
  return result
}
