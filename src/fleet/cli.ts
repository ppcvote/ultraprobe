import { parseArgs } from 'node:util'
import { dirname, join } from 'node:path'
import { realpathSync } from 'node:fs'
import { loadLogo } from '../report/owner-format.js'
import { clientsFor, inside, json, local, save, stat, template } from './files.js'
import { message, runMonth, scanClient } from './history.js'
import { dashboard, report } from './output.js'
import { review } from './review.js'

const help = `Usage: ultraprobe fleet <command> [--config fleet.json]
  init                                      Write a sample config
  run --month YYYY-MM [--force]             Scan missing or failed clients. Force rescans all.
  review --month YYYY-MM --export file      Save pending items in a new private JSON file
  review --month YYYY-MM --import file      Apply decisions and reasons from that file
  report --month YYYY-MM                    Write an owner HTML file for each completed scan
    [--brand-name name] [--brand-logo file] [--brand-color "#RRGGBB"]
  status --month YYYY-MM [--lang en|zh] [--format table|json|html] [--out file]
Project paths are relative to the config. Keep .ultraprobe/fleet and review files private.
`

const allowed = new Map([
  ['init', []], ['run', ['month', 'force']], ['review', ['month', 'export', 'import']],
  ['report', ['month', 'brand-name', 'brand-logo', 'brand-color']],
  ['status', ['month', 'format', 'out', 'lang']],
])

export async function fleetCommand([command, ...args]: string[], scan = scanClient) {
  if (!command || command === '--help' || args.includes('--help')) return { code: 0, output: help }
  const options = allowed.get(command)
  if (!options) throw new Error('Unknown fleet command. Run ultraprobe fleet --help.')
  const string = { type: 'string' } as const
  const { values: v } = parseArgs({ args, options: {
    config: string, month: string, force: { type: 'boolean' }, export: string, import: string,
    'brand-name': string, 'brand-logo': string, 'brand-color': string,
    format: string, out: string, lang: string,
  } })
  for (const key of Object.keys(v)) {
    if (key !== 'config' && !options.includes(key)) throw new Error(`Unknown option --${key} for fleet ${command}.`)
  }
  const config = local(v.config ?? 'fleet.json')
  if (command === 'init') {
    save(config, json(template), true)
    return { code: 0, output: `Wrote ${config}\n` }
  }
  const month = v.month
  if (!month || !/^[1-9]\d{3}-(0[1-9]|1[0-2])$/.test(month)) throw new Error('Use --month YYYY-MM.')
  const clients = clientsFor(config)
  function destination(file: string) {
    const path = local(file)
    const parent = realpathSync(dirname(path))
    if (clients.some(c => inside(c.root, parent)) || inside(join(realpathSync(dirname(config)), '.ultraprobe', 'fleet'), parent)) {
      throw new Error('Save fleet exports outside project and history folders.')
    }
    return path
  }
  if (command === 'review') {
    if (!!v.import === !!v.export) throw new Error('Choose --export file or --import file.')
    return { code: 0, output: review(clients, month, destination(v.import || v.export!), !!v.import) }
  }
  if (command === 'status') {
    const format = v.format ?? 'table'
    if (!['table', 'json', 'html'].includes(format)) throw new Error('Use --format table, json or html.')
    if (!['en', 'zh', 'zh-TW'].includes(v.lang ?? 'en')) throw new Error('Use --lang en or zh.')
    const output = dashboard(clients, month, format, (v.lang ?? 'en') !== 'en')
    if (v.out !== undefined) save(destination(v.out), output, true)
    return { code: 0, output: v.out ? `Wrote ${v.out}\n` : output }
  }

  let logo
  if (v['brand-logo'] !== undefined) {
    const file = local(v['brand-logo'])
    if (!stat(file)?.isFile() || !/\.(png|jpe?g|webp)$/i.test(file)) throw new Error('Use a local PNG, JPEG or WebP logo.')
    logo = loadLogo(file)
  }
  const color = v['brand-color']
  if (color !== undefined && !/^#[a-f\d]{6}$/i.test(color)) throw new Error('Use #RRGGBB for --brand-color.')
  const lines = []
  let failed = 0
  for (const c of clients) {
    try {
      const result = command === 'run' ? await runMonth(c, month, !!v.force, scan)
        : report(c, month, v['brand-name'], logo, color)
      lines.push(`${c.id}: ${result}`)
    } catch (err) {
      failed++
      lines.push(`${c.id}: failed. ${message(err)}`)
    }
  }
  lines.push(`Clients: ${clients.length}. Failed: ${failed}.`)
  return { code: failed ? 1 : 0, output: lines.join('\n') + '\n' }
}

export async function runFleetCli(args: string[]) {
  const { output, code } = await fleetCommand(args)
  process.stdout.write(output)
  process.exitCode = code
}
