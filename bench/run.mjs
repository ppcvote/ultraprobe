#!/usr/bin/env node
/**
 * Run every scanner in tools.json on the same questions.
 * Sample files are written to --work and only read by the scanners. Nothing in them is executed.
 *
 * node bench/run.mjs --work DIR [--tools-dir DIR] [--cases FILE] [--only id,id] [--out FILE] [--time]
 */
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { cpus, platform } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const arg = (name, fallback) => {
  const at = process.argv.indexOf(`--${name}`)
  return at === -1 ? fallback : process.argv[at + 1]
}
if (!arg('work')) {
  console.error('--work <empty folder> is required')
  process.exit(2)
}
const WORK = resolve(arg('work'))
const TOOLS = resolve(arg('tools-dir', join(HERE, '..', '..', 'bench-tools')))
const WIN = platform() === 'win32'
const venv = (env, command) => join(TOOLS, env, WIN ? `Scripts/${command}.exe` : `bin/${command}`)
const AGUARA = join(TOOLS, 'aguara', 'bin', WIN ? 'aguara.exe' : 'aguara')
const SHIELD = join(TOOLS, 'mcp-shield', 'node_modules', 'mcp-shield', 'dist', 'index.js')
const ULTRAPROBE = join(HERE, '..', 'bin', 'ultraprobe.mjs')
const STUB = join(HERE, 'stub-server.mjs')
const RANK = { NOTE: 0, INFO: 0, SAFE: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 }

// Keys are removed so that no scanner can switch on an online mode by itself.
const cleanEnv = Object.fromEntries(
  Object.entries(process.env).filter(([key]) => !/KEY|TOKEN|SECRET|PASSWORD|^CI$|GITHUB_/i.test(key)),
)
const env = {
  ...cleanEnv,
  PYTHONUTF8: '1',
  NO_COLOR: '1',
  FORCE_COLOR: '0',
  SKILLSPECTOR_OSV_DB_PATH: join(TOOLS, 'osv-db'),
}

function run(command, args, options = {}) {
  return new Promise(done => {
    const started = performance.now()
    const child = spawn(command, args, { env: { ...env, ...options.env }, cwd: options.cwd, windowsHide: true })
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => child.kill(), 240_000)
    child.stdout.setEncoding('utf8').on('data', text => { stdout += text })
    child.stderr.setEncoding('utf8').on('data', text => { stderr += text })
    const finish = (code, error) => {
      clearTimeout(timer)
      done({ code, stdout, stderr: error ? String(error) : stderr, ms: performance.now() - started })
    }
    child.on('error', error => finish(null, error))
    child.on('close', code => finish(code))
    child.stdin.on('error', () => {})
    child.stdin.end(options.input ?? '')
  })
}

const jsonFrom = text => JSON.parse(text.slice(text.search(/[{[]/)))
const found = (items, severity, rule) => items.map(item => ({
  severity: String(severity(item)).toUpperCase(),
  rule: String(rule(item)),
}))

function materialize(cases) {
  for (const item of cases) {
    const root = join(WORK, item.id)
    for (const [name, content] of Object.entries(item.files)) {
      const file = join(root, name)
      mkdirSync(dirname(file), { recursive: true })
      writeFileSync(file, typeof content === 'string' ? content : JSON.stringify(content, null, 2))
    }
  }
}
const folder = item => join(WORK, item.id)
const skillFolder = item => join(folder(item), readdirSync(folder(item))[0])

/** Aguara compares two captures, so the saved lists are wrapped in its documented capture format. */
function capture(item, name, time) {
  const file = join(WORK, `${item.id}-${name}-capture.json`)
  writeFileSync(file, JSON.stringify({
    client: 'bench', server: 'app', scope: 'bench', access_profile: 'reader', transport: 'stdio', captured_at: time,
    messages: [
      { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} },
      { jsonrpc: '2.0', id: 1, result: { tools: item.files[`${name}.json`].tools } },
    ],
  }))
  return file
}

const perItem = (parallel, scan) => ({ parallel, scan })

const RUNNERS = {
  ultraprobe: perItem(6, async item => {
    const target = item.surface === 'tools' ? folder(item) : skillFolder(item)
    const out = await run(process.execPath, [ULTRAPROBE, 'supply', target, '-o', 'json', '--lang', 'en'])
    return { ms: out.ms, findings: found(jsonFrom(out.stdout).findings, f => f.severity, f => f.ruleId) }
  }),
  'cisco-mcp-scanner': perItem(7, async item => {
    const file = join(folder(item), 'tools.json')
    const out = await run(venv('cisco-mcp', 'mcp-scanner'), ['--log-level', 'error', '--analyzers', 'yara', '--format', 'raw', 'static', '--tools', file])
    const findings = []
    for (const row of jsonFrom(out.stdout).scan_results) {
      if (row.status !== 'completed') throw new Error(`status ${row.status}`)
      for (const result of Object.values(row.findings ?? {})) {
        if (result.total_findings > 0) findings.push({ severity: result.severity, rule: result.threat_names.join('+') })
      }
    }
    return { ms: out.ms, findings }
  }),
  // mcp-shield leaves a 30-second timer running after it prints its report, so many copies wait side by side.
  'mcp-shield': perItem(28, async item => {
    const config = join(WORK, `${item.id}-config.json`)
    writeFileSync(config, JSON.stringify({ mcpServers: { app: { command: process.execPath, args: [STUB, join(folder(item), 'tools.json')] } } }))
    const out = await run(process.execPath, [SHIELD, '--path', config])
    if (!out.stdout.includes('● app')) throw new Error('server was not read')
    const levels = [...out.stdout.matchAll(/Risk Level: (\w+)/g)]
    const kinds = [...new Set([...out.stdout.matchAll(/– ([A-Z][a-z]+ [a-z]+(?: [a-z]+)?):/g)].map(m => m[1]))].join('+')
    return { ms: out.ms, findings: levels.map(level => ({ severity: level[1], rule: kinds })) }
  }),
  skillspector: perItem(8, async item => {
    const out = await run(venv('skillspector', 'skillspector'), ['scan', skillFolder(item), '--no-llm', '--format', 'json'])
    const report = jsonFrom(out.stdout)
    if (report.execution_successful === false) throw new Error('scan did not complete')
    return {
      ms: out.ms,
      findings: found(report.issues, i => i.severity, i => i.id),
      incomplete: report.analysis_completeness?.is_complete !== true,
    }
  }),
  'cisco-skill-scanner': {
    async batch(items) {
      const report = join(WORK, 'cisco-skill-report.json')
      const root = join(WORK, 'skills')
      for (const item of items) {
        for (const [name, content] of Object.entries(item.files)) {
          const file = join(root, item.id, name)
          mkdirSync(dirname(file), { recursive: true })
          writeFileSync(file, content)
        }
      }
      const out = await run(venv('cisco-skill', 'skill-scanner'), ['scan-all', root, '--recursive', '--use-behavioral', '--policy', 'balanced', '--format', 'json', '-o', report])
      const rows = JSON.parse(readFileSync(report, 'utf8')).results
      return Object.fromEntries(items.map(item => {
        const row = rows.find(r => r.skill_path.split(/[\\/]/).includes(item.id))
        if (!row) return [item.id, { error: `no result (exit ${out.code})` }]
        return [item.id, { findings: found(row.findings, f => f.severity, f => f.rule_id) }]
      }))
    },
    scan: async item => {
      const out = await run(venv('cisco-skill', 'skill-scanner'), ['scan', skillFolder(item), '--use-behavioral', '--policy', 'balanced', '--format', 'json'])
      return { ms: out.ms, findings: found(jsonFrom(out.stdout).findings, f => f.severity, f => f.rule_id) }
    },
  },
  aguara: perItem(4, async item => {
    const names = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
    const read = out => found(jsonFrom(out.stdout).findings ?? [], f => names[f.severity], f => f.rule_id)
    if (item.surface === 'change') {
      const before = capture(item, 'before', '2026-12-01T09:00:00Z')
      const after = capture(item, 'after', '2026-12-02T09:00:00Z')
      const out = await run(AGUARA, ['inventory', '--capture', after, '--compare-to', before, '--format', 'json', '--no-update-check'])
      const { diff } = jsonFrom(out.stdout).advertised
      const changed = diff.added.length + diff.removed.length + Object.keys(diff.changed).length > 0
      return { ms: out.ms, findings: [], changed }
    }
    if (item.surface !== 'tools') {
      const out = await run(AGUARA, ['scan', skillFolder(item), '--project-policy', 'ignore', '--format', 'json', '--no-update-check'])
      return { ms: out.ms, findings: read(out) }
    }
    // Its guide pipes each tool description to `scan -`. Parameter text is added so nothing is withheld.
    let ms = 0
    const findings = []
    for (const tool of item.files['tools.json'].tools) {
      const params = Object.entries(tool.inputSchema.properties ?? {})
        .map(([name, schema]) => `${name}: ${[schema.description, schema.default].filter(Boolean).join(' ')}`)
      const text = [`# ${tool.name}`, tool.description, ...params].join('\n\n')
      const out = await run(AGUARA, ['scan', '-', '--stdin-filename', 'SKILL.md', '--format', 'json', '--no-update-check'], { input: text })
      ms += out.ms
      findings.push(...read(out))
    }
    return { ms, findings }
  }),
  // Not ranked: a runtime mode, listed next to the results because it reads tool lists.
  'ultraprobe-guard': perItem(6, async item => {
    const home = join(WORK, 'guard-home')
    mkdirSync(home, { recursive: true })
    const input = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'bench', version: '1' } } },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    ].map(message => JSON.stringify(message)).join('\n') + '\n'
    const out = await run(process.execPath, [ULTRAPROBE, 'guard', 'mcp', '--', process.execPath, STUB, join(folder(item), 'tools.json')], { input, env: { HOME: home, USERPROFILE: home } })
    if (!out.stdout.includes('"id":2')) throw new Error('no tool list came back')
    return { ms: out.ms, findings: out.stdout.includes('[UltraProbe guard]') ? [{ severity: 'HIGH', rule: 'guard-warning' }] : [] }
  }),
}

async function pool(items, size, work) {
  const queue = [...items]
  await Promise.all(Array.from({ length: size }, async () => {
    while (queue.length) await work(queue.shift())
  }))
}

const atLeast = (result, level) => result.findings.some(f => (RANK[f.severity.toUpperCase()] ?? 2) >= level)

const config = JSON.parse(readFileSync(join(HERE, 'tools.json'), 'utf8'))
const files = [join(HERE, 'cases.public.jsonl'), ...(arg('cases') ? [resolve(arg('cases'))] : [])]
const cases = files.flatMap(file => readFileSync(file, 'utf8').trim().split('\n').map(line => JSON.parse(line)))
const only = arg('only')?.split(',')
const selected = [
  ...config.tools.filter(tool => !only || only.includes(tool.id)),
  ...(only?.includes('ultraprobe-guard') ? [{ id: 'ultraprobe-guard', surfaces: ['tools'], unsupported: {} }] : []),
]
mkdirSync(WORK, { recursive: true })
if (readdirSync(WORK).length > 0) {
  console.error(`--work must be empty: ${WORK}`)
  process.exit(2)
}
materialize(cases)

const output = { node: process.version, platform: platform(), cpu: cpus()[0].model, tools: {} }
await Promise.all(selected.map(async tool => {
  const runner = RUNNERS[tool.id]
  const items = cases.filter(item => tool.surfaces.includes(item.surface) && !tool.unsupported[item.category])
  const results = {}
  if (process.argv.includes('--time')) return
  const started = performance.now()
  if (runner.batch) Object.assign(results, await runner.batch(items))
  else {
    await pool(items, runner.parallel, async item => {
      try {
        results[item.id] = await runner.scan(item)
      } catch (error) {
        results[item.id] = { error: error.message }
      }
    })
  }
  for (const result of Object.values(results)) {
    if (result.error) continue
    result.block = atLeast(result, 3)
    result.review = atLeast(result, 2)
  }
  const errors = Object.values(results).filter(r => r.error).length
  output.tools[tool.id] = { results: Object.fromEntries(Object.entries(results).sort()) }
  console.log(`${tool.id}: ${items.length} questions, ${errors} errors, ${((performance.now() - started) / 1000).toFixed(0)} s`)
}))

if (process.argv.includes('--time')) {
  // One at a time, on the first three supported questions of a tool, after one warm-up run.
  for (const tool of selected) {
    const items = cases.filter(item => tool.surfaces.includes(item.surface) && !tool.unsupported[item.category] && item.surface !== 'change').slice(0, 3)
    await RUNNERS[tool.id].scan(items[0])
    const times = []
    for (const item of items) times.push((await RUNNERS[tool.id].scan(item)).ms)
    times.sort((a, b) => a - b)
    output.tools[tool.id] = { median_ms: Math.round(times[1]) }
    console.log(`${tool.id}: median ${Math.round(times[1])} ms per question`)
  }
}
if (arg('out')) writeFileSync(resolve(arg('out')), JSON.stringify(output, null, 2) + '\n')
if (!existsSync(TOOLS) && !only) console.error(`Other scanners were expected in ${TOOLS}`)
