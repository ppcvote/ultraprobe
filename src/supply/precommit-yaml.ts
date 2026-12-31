/**
 * ultraprobe — YAML subset for pre-commit configs.
 * Supports maps, lists, flow style, anchors/aliases, merge keys, quoted scalars, and comments.
 * Not a full YAML implementation. Strings are parsed, never executed.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export interface YamlNode {
  value: YamlValue
  line: number
  comment: string | null
}

export type YamlValue = null | boolean | number | string | YamlNode[] | YamlMap

export interface YamlMap {
  [key: string]: YamlNode
}

interface Line {
  n: number
  indent: number
  text: string
  comment: string | null
}

interface ParseState {
  lines: Line[]
  i: number
  anchors: Map<string, YamlNode>
}

function indentOf(raw: string): number {
  let n = 0
  for (const ch of raw) {
    if (ch === ' ') n++
    else if (ch === '\t') n += 2
    else break
  }
  return n
}

function stripComment(raw: string): { text: string; comment: string | null } {
  let quote: '"' | "'" | null = null
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i++
        continue
      }
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]!))) {
      const comment = raw.slice(i + 1).trim()
      return { text: raw.slice(0, i).trimEnd(), comment: comment === '' ? null : comment }
    }
  }
  return { text: raw.trimEnd(), comment: null }
}

function flowDepth(text: string): number {
  let depth = 0
  let quote: '"' | "'" | null = null
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i++
        continue
      }
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '[' || ch === '{') depth++
    else if (ch === ']' || ch === '}') depth--
  }
  return depth
}

function preprocess(text: string): Line[] {
  const out: Line[] = []
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  let blockIndent: number | null = null
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!
    const indent = indentOf(raw)
    if (blockIndent !== null) {
      if (raw.trim() === '' || indent > blockIndent) {
        if (raw.trim() !== '') {
          out.push({ n: i + 1, indent, text: raw.trim(), comment: null })
        }
        continue
      }
      blockIndent = null
    }
    const stripped = stripComment(raw)
    let trimmed = stripped.text.trim()
    if (trimmed === '' || trimmed === '---' || trimmed === '...') continue
    let comment = stripped.comment
    let depth = flowDepth(trimmed)
    while (depth > 0 && i + 1 < lines.length) {
      i++
      const next = stripComment(lines[i]!)
      const piece = next.text.trim()
      if (piece !== '') trimmed += ` ${piece}`
      if (next.comment) comment = next.comment
      depth = flowDepth(trimmed)
    }
    out.push({
      n: i + 1,
      indent: indentOf(stripped.text),
      text: trimmed,
      comment,
    })
    const split = splitKey(trimmed)
    if (split && isBlockScalar(split.rest)) blockIndent = indentOf(stripped.text)
  }
  return out
}

function isBlockScalar(rest: string): boolean {
  return /^[|>][+-]?(?:\d+)?$/.test(rest.trim())
}

function consumeIndentedBody(state: ParseState, parentIndent: number): string {
  const parts: string[] = []
  while (state.i < state.lines.length && state.lines[state.i]!.indent > parentIndent) {
    parts.push(state.lines[state.i]!.text)
    state.i++
  }
  return parts.join('\n')
}

function unquote(value: string): string {
  const quote = value[0]
  const inner = value.slice(1, -1)
  if (quote === "'") return inner.replace(/''/g, "'")
  return inner.replace(/\\([\\'"nrt])/g, (_, ch: string) => {
    if (ch === 'n') return '\n'
    if (ch === 'r') return '\r'
    if (ch === 't') return '\t'
    return ch
  })
}

function parseScalarToken(token: string): string | number | boolean | null {
  const value = token.trim()
  if (value === '' || value === '~' || value === 'null' || value === 'Null' || value === 'NULL') return null
  if (value === 'true' || value === 'True' || value === 'TRUE') return true
  if (value === 'false' || value === 'False' || value === 'FALSE') return false
  if ((value.startsWith('"') && value.endsWith('"') && value.length >= 2)
    || (value.startsWith("'") && value.endsWith("'") && value.length >= 2)) {
    return unquote(value)
  }
  return value
}

function skipWs(text: string, i: number): number {
  while (i < text.length && /\s/.test(text[i]!)) i++
  return i
}

function cloneValue(value: YamlValue): YamlValue {
  if (Array.isArray(value)) {
    return value.map(item => ({ value: cloneValue(item.value), line: item.line, comment: item.comment }))
  }
  if (value && typeof value === 'object') {
    const out: YamlMap = {}
    for (const [key, node] of Object.entries(value)) {
      out[key] = { value: cloneValue(node.value), line: node.line, comment: node.comment }
    }
    return out
  }
  return value
}

function parseFlow(text: string, start: number, line: number, anchors: Map<string, YamlNode>): { node: YamlNode; end: number } {
  const i = skipWs(text, start)
  if (text[i] === '{') return parseFlowMap(text, i, line, anchors)
  if (text[i] === '[') return parseFlowSeq(text, i, line, anchors)
  return parseFlowScalar(text, i, line, anchors)
}

function parseFlowScalar(text: string, start: number, line: number, anchors: Map<string, YamlNode>, asKey = false): { node: YamlNode; end: number } {
  let i = skipWs(text, start)
  let anchor: string | null = null
  if (text[i] === '&') {
    const match = text.slice(i).match(/^&([A-Za-z0-9_-]+)/)
    if (!match) throw new Error(`YAML line ${line}: invalid anchor`)
    anchor = match[1]!
    i = skipWs(text, i + match[0].length)
  }
  if (text[i] === '*') {
    const match = text.slice(i).match(/^\*([A-Za-z0-9_-]+)/)
    if (!match) throw new Error(`YAML line ${line}: invalid alias`)
    const found = anchors.get(match[1]!)
    if (!found) throw new Error(`YAML line ${line}: unknown alias *${match[1]}`)
    return { node: { value: cloneValue(found.value), line, comment: found.comment }, end: i + match[0].length }
  }
  if (text[i] === '"' || text[i] === "'") {
    const quote = text[i]!
    let j = i + 1
    let out = quote
    while (j < text.length) {
      const ch = text[j]!
      out += ch
      if (quote === '"' && ch === '\\' && j + 1 < text.length) {
        out += text[j + 1]!
        j += 2
        continue
      }
      if (ch === quote) {
        if (quote === "'" && text[j + 1] === "'") {
          out += "'"
          j += 2
          continue
        }
        j++
        break
      }
      j++
    }
    const node: YamlNode = { value: parseScalarToken(out), line, comment: null }
    if (anchor) anchors.set(anchor, node)
    return { node, end: j }
  }
  let j = i
  const stop = asKey ? /[,:\]\}]/ : /[,\]\}]/
  while (j < text.length && !stop.test(text[j]!)) j++
  const node: YamlNode = { value: parseScalarToken(text.slice(i, j).trim()), line, comment: null }
  if (anchor) anchors.set(anchor, node)
  return { node, end: j }
}

function parseFlowSeq(text: string, start: number, line: number, anchors: Map<string, YamlNode>): { node: YamlNode; end: number } {
  const items: YamlNode[] = []
  let i = skipWs(text, start + 1)
  if (text[i] === ']') return { node: { value: items, line, comment: null }, end: i + 1 }
  while (i < text.length) {
    const parsed = parseFlow(text, i, line, anchors)
    items.push(parsed.node)
    i = skipWs(text, parsed.end)
    if (text[i] === ',') {
      i = skipWs(text, i + 1)
      if (text[i] === ']') return { node: { value: items, line, comment: null }, end: i + 1 }
      continue
    }
    if (text[i] === ']') return { node: { value: items, line, comment: null }, end: i + 1 }
    throw new Error(`YAML line ${line}: expected ',' or ']' in flow list`)
  }
  throw new Error(`YAML line ${line}: unclosed flow list`)
}

function parseFlowMap(text: string, start: number, line: number, anchors: Map<string, YamlNode>): { node: YamlNode; end: number } {
  const map: YamlMap = {}
  let i = skipWs(text, start + 1)
  if (text[i] === '}') return { node: { value: map, line, comment: null }, end: i + 1 }
  while (i < text.length) {
    const keyParsed = parseFlowScalar(text, i, line, anchors, true)
    const key = String(keyParsed.node.value ?? '')
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new Error(`YAML line ${line}: forbidden key ${key}`)
    }
    i = skipWs(text, keyParsed.end)
    if (text[i] !== ':') throw new Error(`YAML line ${line}: expected ':' in flow map`)
    const valueParsed = parseFlow(text, i + 1, line, anchors)
    map[key] = valueParsed.node
    i = skipWs(text, valueParsed.end)
    if (text[i] === ',') {
      i = skipWs(text, i + 1)
      if (text[i] === '}') return { node: { value: map, line, comment: null }, end: i + 1 }
      continue
    }
    if (text[i] === '}') return { node: { value: map, line, comment: null }, end: i + 1 }
    throw new Error(`YAML line ${line}: expected ',' or '}' in flow map`)
  }
  throw new Error(`YAML line ${line}: unclosed flow map`)
}

function takeAnchor(text: string): { anchor: string | null; rest: string } {
  const match = text.match(/^&([A-Za-z0-9_-]+)(?:\s+(.*))?$/)
  if (!match) return { anchor: null, rest: text }
  return { anchor: match[1]!, rest: (match[2] ?? '').trim() }
}

function resolveAlias(text: string, line: number, comment: string | null, anchors: Map<string, YamlNode>): YamlNode | null {
  const match = text.match(/^\*([A-Za-z0-9_-]+)$/)
  if (!match) return null
  const found = anchors.get(match[1]!)
  if (!found) throw new Error(`YAML line ${line}: unknown alias *${match[1]}`)
  return { value: cloneValue(found.value), line, comment: comment ?? found.comment }
}

function parseInlineValue(text: string, line: number, comment: string | null, anchors: Map<string, YamlNode>): YamlNode {
  const aliased = resolveAlias(text, line, comment, anchors)
  if (aliased) return aliased
  const anchored = takeAnchor(text)
  const body = anchored.rest
  let node: YamlNode
  if (body === '') node = { value: null, line, comment }
  else if (body.startsWith('{') || body.startsWith('[')) {
    node = parseFlow(body, 0, line, anchors).node
    node.comment = comment
  } else {
    node = { value: parseScalarToken(body), line, comment }
  }
  if (anchored.anchor) anchors.set(anchored.anchor, node)
  return node
}

function splitKey(text: string): { key: string; rest: string } | null {
  let quote: '"' | "'" | null = null
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i++
        continue
      }
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === ':' && (i === text.length - 1 || /\s/.test(text[i + 1]!) || text[i + 1] === '{' || text[i + 1] === '[')) {
      const key = String(parseScalarToken(text.slice(0, i).trim()))
      return { key, rest: text.slice(i + 1).trim() }
    }
  }
  return null
}

function applyMerge(map: YamlMap, node: YamlNode, line: number): void {
  const sources = Array.isArray(node.value) ? node.value : [node]
  for (const source of sources) {
    const merged = source.value
    if (!merged || typeof merged !== 'object' || Array.isArray(merged)) {
      throw new Error(`YAML line ${line}: merge source is not a map`)
    }
    for (const [key, child] of Object.entries(merged)) {
      if (map[key] === undefined) map[key] = child
    }
  }
}

function parseNode(state: ParseState, minIndent: number): YamlNode {
  const line = state.lines[state.i]
  if (!line) return { value: null, line: 1, comment: null }
  if (line.indent < minIndent) return { value: null, line: line.n, comment: null }
  if (line.text.startsWith('- ') || line.text === '-') return parseSeq(state, line.indent)
  if (splitKey(line.text)) return parseMap(state, line.indent)
  state.i++
  return parseInlineValue(line.text, line.n, line.comment, state.anchors)
}

function isSeqLine(line: Line | undefined): boolean {
  return Boolean(line && (line.text.startsWith('- ') || line.text === '-'))
}

function nestedChild(state: ParseState, parentIndent: number): YamlNode | null {
  const next = state.lines[state.i]
  if (!next) return null
  if (next.indent > parentIndent) {
    if (!isSeqLine(next) && !splitKey(next.text)) {
      const line = next.n
      const comment = next.comment
      const body = consumeIndentedBody(state, parentIndent)
      return { value: body, line, comment }
    }
    return parseNode(state, next.indent)
  }
  // YAML allows a sequence at the same indent as its parent key:
  // repos:
  // - repo: ...
  if (next.indent === parentIndent && isSeqLine(next)) return parseSeq(state, next.indent)
  return null
}

function readValue(state: ParseState, keyLine: Line, rest: string): YamlNode {
  const anchored = takeAnchor(rest)
  if (rest === '' || (anchored.anchor && anchored.rest === '')) {
    const node = nestedChild(state, keyLine.indent) ?? { value: null, line: keyLine.n, comment: keyLine.comment }
    if (anchored.anchor) state.anchors.set(anchored.anchor, node)
    return node
  }
  if (isBlockScalar(rest) || isBlockScalar(takeAnchor(rest).rest)) {
    const body = consumeIndentedBody(state, keyLine.indent)
    const node: YamlNode = { value: body, line: keyLine.n, comment: keyLine.comment }
    const anchored = takeAnchor(rest)
    if (anchored.anchor) state.anchors.set(anchored.anchor, node)
    return node
  }
  const node = parseInlineValue(rest, keyLine.n, keyLine.comment, state.anchors)
  if (typeof node.value === 'string') {
    while (state.i < state.lines.length) {
      const next = state.lines[state.i]!
      if (next.indent <= keyLine.indent) break
      if (isSeqLine(next) || splitKey(next.text)) break
      node.value = `${node.value} ${next.text}`
      state.i++
    }
  }
  return node
}

function putKey(map: YamlMap, key: string, node: YamlNode, line: number): void {
  if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
    throw new Error(`YAML line ${line}: forbidden key ${key}`)
  }
  if (key === '<<') applyMerge(map, node, line)
  else map[key] = node
}

function parseMap(state: ParseState, minIndent: number): YamlNode {
  const start = state.lines[state.i]!
  const map: YamlMap = {}
  while (state.i < state.lines.length) {
    const line = state.lines[state.i]!
    if (line.indent < minIndent) break
    if (line.indent > minIndent) throw new Error(`YAML line ${line.n}: unexpected indent`)
    if (line.text.startsWith('- ') || line.text === '-') break
    const split = splitKey(line.text)
    if (!split) throw new Error(`YAML line ${line.n}: expected key: value`)
    state.i++
    putKey(map, split.key, readValue(state, line, split.rest), line.n)
  }
  return { value: map, line: start.n, comment: null }
}

function parseSeq(state: ParseState, minIndent: number): YamlNode {
  const start = state.lines[state.i]!
  const items: YamlNode[] = []
  while (state.i < state.lines.length) {
    const line = state.lines[state.i]!
    if (line.indent < minIndent) break
    if (line.indent > minIndent) throw new Error(`YAML line ${line.n}: unexpected indent`)
    if (!(line.text.startsWith('- ') || line.text === '-')) break
    const rest = line.text === '-' ? '' : line.text.slice(2).trim()
    state.i++
    if (rest === '') {
      items.push(nestedChild(state, line.indent) ?? { value: null, line: line.n, comment: line.comment })
      continue
    }
    const anchored = takeAnchor(rest)
    const body = anchored.anchor ? anchored.rest : rest
    if (anchored.anchor && body === '') {
      const node = nestedChild(state, line.indent) ?? { value: null, line: line.n, comment: line.comment }
      state.anchors.set(anchored.anchor, node)
      items.push(node)
      continue
    }
    const split = body ? splitKey(body) : null
    if (split) {
      const map: YamlMap = {}
      const firstLine: Line = { ...line, text: body }
      putKey(map, split.key, readValue(state, firstLine, split.rest), line.n)
      while (state.i < state.lines.length) {
        const next = state.lines[state.i]!
        if (next.indent <= line.indent) break
        if (next.text.startsWith('- ') || next.text === '-') break
        const nested = splitKey(next.text)
        if (!nested) throw new Error(`YAML line ${next.n}: expected key: value`)
        state.i++
        putKey(map, nested.key, readValue(state, next, nested.rest), next.n)
      }
      const mapNode: YamlNode = { value: map, line: line.n, comment: line.comment }
      if (anchored.anchor) state.anchors.set(anchored.anchor, mapNode)
      items.push(mapNode)
      continue
    }
    const node = parseInlineValue(body, line.n, line.comment, state.anchors)
    if (anchored.anchor) state.anchors.set(anchored.anchor, node)
    items.push(node)
  }
  return { value: items, line: start.n, comment: null }
}

/** Parse a pre-commit YAML document. Throws on malformed input. */
export function parsePrecommitYaml(text: string): YamlNode {
  if (text.includes('\0')) throw new Error('YAML contains a NUL byte')
  const lines = preprocess(text)
  if (lines.length === 0) return { value: {}, line: 1, comment: null }
  const state: ParseState = { lines, i: 0, anchors: new Map() }
  const node = parseNode(state, lines[0]!.indent)
  if (state.i < lines.length) {
    throw new Error(`YAML line ${lines[state.i]!.n}: unexpected content`)
  }
  return node
}

export function yamlMap(node: YamlNode | undefined): YamlMap | null {
  if (!node) return null
  const value = node.value
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  return value
}

export function yamlString(node: YamlNode | undefined): string | null {
  if (!node || node.value === null || node.value === undefined) return null
  if (typeof node.value === 'string' || typeof node.value === 'number' || typeof node.value === 'boolean') {
    return String(node.value)
  }
  return null
}
