import { lstatSync, readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { cycloneDx, previousInventory } from './cyclonedx.js'
import { compare } from './inventory.js'
import { renderTable } from './report.js'
import { scanAibom } from './scan.js'

const help = [
  'Usage: ultraprobe aibom [path] [options]',
  'Read local files without running code or contacting providers. The default path is .',
  '  -o, --output, --format <markdown|html|json|cyclonedx>  Default: markdown',
  '  --lang <en|zh-TW>  Language for Markdown and HTML',
  '  --diff <file>      Compare with a previous UltraProbe JSON or CycloneDX inventory',
  '  -h, --help         Show this help',
].join('\n')

function loadPrevious(file: string) {
  try {
    const stat = lstatSync(file)
    if (!stat.isFile() || stat.size > 64_000_000) throw new Error('Invalid file')
    return previousInventory(JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, '')))
  } catch {
    throw new Error('Cannot read the previous inventory. Use UltraProbe aibom JSON or CycloneDX JSON up to 64 MB.')
  }
}

export function aibomOutput(args: string[], lang: 'en' | 'zh-TW' = 'en'): string {
  const { values, positionals } = parseArgs({
    args, allowPositionals: true,
    options: {
      help: { type: 'boolean', short: 'h' },
      output: { type: 'string', short: 'o' },
      format: { type: 'string' },
      lang: { type: 'string' },
      diff: { type: 'string' },
    },
  })
  if (values.help) return help
  if (positionals.length > 1) throw new Error('Provide one path. See ultraprobe aibom --help.')
  if (values.output && values.format) throw new Error('Choose either --output or --format.')
  const format = values.output ?? values.format ?? 'markdown'
  const language = values.lang ?? lang
  if (language !== 'en' && language !== 'zh-TW') throw new Error('Use --lang en or --lang zh-TW.')
  if (!['markdown', 'md', 'html', 'json', 'cyclonedx'].includes(format)) throw new Error('Use markdown, html, json or cyclonedx.')
  const previous = values.diff === undefined ? undefined : loadPrevious(values.diff)
  const report = scanAibom(positionals[0] ?? '.')
  if (previous) report.diff = compare(previous, report)
  if (format === 'json') return JSON.stringify({ format: 'ultraprobe-aibom', version: 1, ...report }, null, 2)
  if (format === 'cyclonedx') return JSON.stringify(cycloneDx(report), null, 2)
  return renderTable(report, language, format === 'html')
}

export async function runAibom(args: string[], lang: 'en' | 'zh-TW') {
  process.stdout.write(aibomOutput(args, lang) + '\n')
}
