import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { parseRenderFormat, renderSupplyReport } from '../report/render.js'
import { hygieneFindings } from '../supply/mcp-config-hygiene.js'
import { parseMcpConfigDocument } from '../supply/mcp-config-parse.js'
import { detectLang } from '../supply/report.js'
import { applyRules } from '../supply/rules.js'
import { applyRulesFileChecks } from '../supply/rules-extra.js'
import type { SupplyFinding } from '../supply/types.js'
import { compare } from './compare.js'
import { collect, LOCK_FILE, readLock, toolSource, writeLock, type Input } from './snapshot.js'

const HELP = [
  'Usage: ultraprobe lock [path] [--check] [--tools [agent/]server=file.json]',
  'Save ultraprobe.lock.json in the project directory. Review inputs before updating it.',
  '  --check          Compare without writing. Exit 1 for new high or critical findings.',
  '  --from <file>    Read a trusted lock file for --check.',
  '  --tools <list>   Supply a saved tools/list response. Repeat for more servers.',
  '  --show-text      With --check, quote the new wording of changed sentences. Likely secrets are masked.',
  '  -o, --output     table, json or sarif',
  '  --lang           en or zh-TW',
].join('\n')

function scan(root: string, { entry, text, tool }: Input): SupplyFinding[] {
  const { id, file, kind } = entry
  // Read decoded strings, including schema descriptions. Never follow config commands or imports.
  let body = text
  if (kind === 'mcp') {
    const strings: string[] = []
    JSON.parse(text, (key, value) => {
      if (key) strings.push(key)
      if (typeof value === 'string') strings.push(value)
      return value
    })
    body = strings.join('\n')
  }
  const findings = applyRules(id, file, body, { agentLoaded: true })
  if (kind === 'rules') findings.push(...applyRulesFileChecks(id, file, resolve(root, file), root, body))
  if (kind === 'mcp') {
    // Lines in decoded string fields are not source line numbers.
    for (const f of findings) f.evidence.line = 1
    if (!tool) {
      const { servers } = parseMcpConfigDocument(text, file, { cwd: root })
      for (const server of servers) {
        findings.push(...hygieneFindings(server, { itemId: id, file, line: 1, homedir: undefined }, undefined))
      }
    }
  }
  return findings
}

export function lockCommand(args: string[]): { text: string; exitCode: number } {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: {
    help: { type: 'boolean', short: 'h' }, check: { type: 'boolean' }, 'show-text': { type: 'boolean' }, from: { type: 'string' },
    tools: { type: 'string', multiple: true }, output: { type: 'string', short: 'o' }, lang: { type: 'string' },
  } })
  if (values.help) return { text: HELP, exitCode: 0 }
  if (positionals.length > 1 || ((values.from !== undefined || values['show-text']) && !values.check)) throw new Error(HELP)
  if (values.lang !== undefined && !['en', 'zh-TW'].includes(values.lang)) throw new Error('Expected --lang en or zh-TW.')
  const format = parseRenderFormat(values.output)
  const path = positionals[0] ?? '.'
  const root = resolve(path)
  const target = join(root, LOCK_FILE)
  const from = values.from ?? target
  const saved = existsSync(from) ? readLock(from) : undefined
  if (values.check && !saved) throw new Error('No lock file found. Run ultraprobe lock first.')
  const sources = values.tools?.map(arg => toolSource(root, arg)) ?? saved?.sources ?? []
  sources.sort((a, b) => {
    const x = JSON.stringify(a), y = JSON.stringify(b)
    return x < y ? -1 : x > y ? 1 : 0
  })
  const inputs = collect(root, sources)
  const previous = values.check ? saved : undefined
  const old = new Map(previous?.entries.map(e => [e.id, e.sha256]))
  const scanned = inputs.filter(i => old.get(i.entry.id) !== i.entry.sha256).flatMap(i => scan(root, i))
  const { lock, report } = compare(path, sources, inputs, scanned, previous, values['show-text'])
  const result = renderSupplyReport(report, format, detectLang(values.lang), 'high')
  if (!values.check) {
    writeLock(target, lock)
    result.exitCode = 0
  }
  return result
}

export function runLock(args: string[]): void {
  const result = lockCommand(args)
  process.stdout.write(result.text + '\n')
  process.exitCode = result.exitCode
}
