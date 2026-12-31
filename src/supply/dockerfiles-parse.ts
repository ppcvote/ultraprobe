/**
 * ultraprobe — parse Dockerfile / Containerfile instructions.
 * Handles continuations, heredocs, JSON-form RUN, parser directives, and
 * case-insensitive keywords. Does not execute or expand ARG values.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export interface DockerInstruction {
  line: number
  keyword: string
  args: string
  raw: string
  flags: Record<string, string>
  body: string
}

const DIRECTIVE = /^#\s*(syntax|escape|check)\s*=\s*(\S+)\s*$/i
const HEREDOC = /<<(-)?\s*(?:'([^']+)'|"([^"]+)"|\\?([A-Za-z_][A-Za-z0-9_]*))/g

function stripBom(text: string): string {
  return text.replace(/^\uFEFF/, '')
}

function parserEscape(lines: string[]): string {
  for (const raw of lines) {
    const trimmed = raw.trim()
    if (trimmed === '') continue
    const directive = trimmed.match(DIRECTIVE)
    if (directive) {
      if (directive[1]!.toLowerCase() === 'escape') {
        const value = directive[2]!
        if (value === '`' || value === '\\') return value
      }
      continue
    }
    break
  }
  return '\\'
}

function stripComment(line: string): string {
  const trimmed = line.trim()
  if (trimmed.startsWith('#')) return ''
  return line
}

function endsWithEscape(line: string, escape: string): boolean {
  const trimmed = line.replace(/\s+$/, '')
  if (!trimmed.endsWith(escape)) return false
  if (escape === '\\') {
    let n = 0
    for (let i = trimmed.length - 1; i >= 0 && trimmed[i] === '\\'; i--) n++
    return n % 2 === 1
  }
  return true
}

function dropEscape(line: string, escape: string): string {
  const trimmed = line.replace(/\s+$/, '')
  return trimmed.slice(0, trimmed.length - escape.length)
}

function heredocTags(text: string): Array<{ tag: string; stripTabs: boolean }> {
  const tags: Array<{ tag: string; stripTabs: boolean }> = []
  HEREDOC.lastIndex = 0
  let match: RegExpExecArray | null
  while ((match = HEREDOC.exec(text))) {
    const tag = match[2] ?? match[3] ?? match[4]
    if (!tag) continue
    tags.push({ tag, stripTabs: match[1] === '-' })
  }
  return tags
}

function parseFlags(args: string): { flags: Record<string, string>; rest: string } {
  const flags: Record<string, string> = {}
  let rest = args.trim()
  while (rest.startsWith('--')) {
    const match = rest.match(/^--([A-Za-z0-9-]+)(?:=(\S+))?(?:\s+|$)/)
    if (!match) break
    flags[match[1]!.toLowerCase()] = match[2] ?? ''
    rest = rest.slice(match[0].length).trim()
  }
  return { flags, rest }
}

function jsonBody(args: string): string | null {
  const trimmed = args.trim()
  if (!trimmed.startsWith('[')) return null
  try {
    const parsed = JSON.parse(trimmed) as unknown
    if (!Array.isArray(parsed) || parsed.some(item => typeof item !== 'string')) return null
    return parsed.join(' ')
  } catch {
    return null
  }
}

/** Parse Dockerfile text into instructions. Heredoc bodies stay inside the owning instruction. */
export function parseDockerfile(text: string): DockerInstruction[] {
  const lines = stripBom(text).split(/\r?\n/)
  const escape = parserEscape(lines)
  const instructions: DockerInstruction[] = []
  let i = 0
  let seenInstruction = false

  while (i < lines.length) {
    const start = i
    const rawLine = lines[i]!
    const trimmed = rawLine.trim()
    if (!seenInstruction) {
      if (trimmed === '' || DIRECTIVE.test(trimmed) || trimmed.startsWith('#')) {
        i++
        continue
      }
    }
    if (trimmed === '' || trimmed.startsWith('#')) {
      i++
      continue
    }

    let collected = stripComment(rawLine)
    while (endsWithEscape(collected, escape) && i + 1 < lines.length) {
      collected = dropEscape(collected, escape)
      i++
      const next = lines[i]!
      if (next.trim().startsWith('#')) continue
      collected += ` ${next.trim()}`
    }

    const header = collected.trim()
    const keywordMatch = header.match(/^([A-Za-z]+)\s*(.*)$/)
    if (!keywordMatch) {
      i++
      continue
    }
    seenInstruction = true
    const keyword = keywordMatch[1]!.toUpperCase()
    let args = keywordMatch[2]!.trim()
    const heredocs = heredocTags(args)
    const bodyLines: string[] = []
    if (heredocs.length > 0) {
      const pending = [...heredocs]
      while (pending.length > 0 && i + 1 < lines.length) {
        i++
        const bodyLine = lines[i]!
        const current = pending[0]!
        const candidate = current.stripTabs ? bodyLine.replace(/^\t+/, '') : bodyLine
        bodyLines.push(bodyLine)
        if (candidate.trim() === current.tag) pending.shift()
      }
    }

    const { flags, rest } = parseFlags(args)
    const json = keyword === 'RUN' || keyword === 'CMD' || keyword === 'ENTRYPOINT' ? jsonBody(rest) : null
    const body = [json ?? rest, ...bodyLines].filter(part => part !== '').join('\n')
    instructions.push({
      line: start + 1,
      keyword,
      args: rest,
      raw: header,
      flags,
      body,
    })
    i++
  }
  return instructions
}

export function instructionIdentity(instruction: DockerInstruction): string {
  return `${instruction.keyword}\0${instruction.body.replace(/\s+/g, ' ').trim()}`
}
