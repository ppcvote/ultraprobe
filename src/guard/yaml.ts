/**
 * ultraprobe guard — tiny YAML subset for policy files.
 * Supports maps, nested maps, string/number/bool lists, comments, quoted scalars.
 * Not a full YAML implementation.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export function parseYaml(text: string): unknown {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  const root: Record<string, unknown> = {}
  const stack: { indent: number; value: Record<string, unknown> | unknown[] }[] = [
    { indent: -1, value: root },
  ]

  for (let n = 0; n < lines.length; n++) {
    const raw = lines[n]
    if (/^\s*(#|$)/.test(raw)) continue
    const indent = raw.match(/^ */)![0].length
    const line = raw.trim()
    while (stack.length > 1 && indent <= stack[stack.length - 1].indent) stack.pop()
    const parent = stack[stack.length - 1].value

    if (line.startsWith('- ')) {
      if (!Array.isArray(parent)) throw new Error(`YAML line ${n + 1}: list item without a list`)
      parent.push(parseScalar(line.slice(2).trim()))
      continue
    }

    const colon = splitKey(line)
    if (!colon) throw new Error(`YAML line ${n + 1}: expected key: value`)
    if (Array.isArray(parent)) throw new Error(`YAML line ${n + 1}: map entry inside a list`)
    const { key, rest } = colon
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new Error(`YAML line ${n + 1}: forbidden key ${key}`)
    }
    if (rest === '') {
      const next = peekNext(lines, n)
      const child: Record<string, unknown> | unknown[] = next?.startsWith('- ') ? [] : {}
      parent[key] = child
      stack.push({ indent, value: child })
    } else {
      parent[key] = parseScalar(rest)
    }
  }
  return root
}

function peekNext(lines: string[], from: number): string | undefined {
  for (let i = from + 1; i < lines.length; i++) {
    if (/^\s*(#|$)/.test(lines[i])) continue
    return lines[i].trim()
  }
  return undefined
}

function splitKey(line: string): { key: string; rest: string } | null {
  const m = line.match(/^([A-Za-z0-9_.:-]+)\s*:\s*(.*)$/)
  if (!m) return null
  return { key: m[1], rest: m[2] }
}

function parseScalar(value: string): unknown {
  if (value === '' || value === '~' || value === 'null') return null
  if (value === 'true') return true
  if (value === 'false') return false
  if (/^-?\d+(\.\d+)?$/.test(value)) return Number(value)
  if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
    return value.slice(1, -1)
  }
  const hash = value.indexOf(' #')
  return hash === -1 ? value : value.slice(0, hash).trim()
}
