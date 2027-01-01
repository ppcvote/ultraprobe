/**
 * ultraprobe — CLI Entry Point
 * Uses Node 18.11+ built-in util.parseArgs() (the `default` option needs 18.11)
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { parseArgs } from 'node:util'
import { readFileSync } from 'node:fs'
import { scanDefense } from './core/defense.js'
import { detectPii } from './core/pii.js'
import { fetchUrl } from './web/fetch.js'
import { runSeoScan } from './web/seo.js'
import { runAeoScan } from './web/aeo.js'
import { runAaoScan } from './web/aao.js'
import { detectChatbots } from './web/chatbot.js'
import { formatTable } from './output/table.js'
import { formatJson } from './output/json.js'
import { formatSarif } from './output/sarif.js'
import { bold, dim, cyan, yellow } from './output/ansi.js'
import type { ScanReport, OutputFormat, UrlScanResult, AvsResult, Grade, PiiMatch, Severity } from './types.js'
import { VERSION } from './version.js'
import { scanSupply, supplyGateFailed, adapterFailed } from './supply/scan.js'
import { isPackageSpec } from './supply/package-spec.js'
import { scanPublishedPackage } from './supply/package-scan.js'
import { DEFAULT_MAX_PACKAGES, depsScanFailed, scanDependencyDiff } from './supply/deps-scan.js'
import { assertSafeGitRef } from './supply/deps-git.js'
import { detectLang, formatSupplyJson, formatSupplySarif, formatSupplyTable } from './supply/report.js'
import { auditMcpConfig, mcpConfigGateFailed } from './supply/mcp-config-audit.js'
import { scanAgentRules } from './supply/rules-scan.js'
import { scanWorkflows } from './supply/workflows-scan.js'
import { scanPrecommit } from './supply/precommit-scan.js'
import { scanDockerfiles } from './supply/dockerfiles-scan.js'
import { scanPkgconfig } from './supply/pkgconfig-scan.js'
import { scanAll } from './supply/all-scan.js'
import { formatMcpConfigJson, formatMcpConfigSarif, formatMcpConfigTable } from './supply/mcp-config-report.js'
import { McpConfigParseError } from './supply/mcp-config-parse.js'
import { askWithRouter, explainGrayFindings, routerFromEnv } from './supply/explain.js'
import { runMonitorCli } from './monitor/cli.js'
import { runFleetCli } from './fleet/cli.js'
import { runActionCommentCli, runReportCli } from './report/cli.js'
import { runOutage } from './outage/cli.js'
import { runScore } from './score/cli.js'
import { runBadge } from './badge/cli.js'
import { runGuard } from './guard/cli.js'
import { runMcpCli } from './mcp/cli.js'
import { runHooksCli } from './hooks/cli.js'
import { runInitCli } from './init/cli.js'
import {
  applyMcpBaseline,
  applyScanBaseline,
  applySupplyBaseline,
  baselineFromMcp,
  baselineFromScan,
  baselineFromSupply,
  baselineWritePath,
  emitBaselineWarnings,
  loadBaselineFile,
  resolveBaselinePath,
  writeBaselineFile,
} from './baseline.js'
import type { SupplyReport } from './supply/types.js'
import type { McpConfigAuditReport } from './supply/mcp-config-audit.js'

const OUTPUT_FORMATS: readonly OutputFormat[] = ['table', 'json', 'sarif']

const HELP = `
${bold('ultraprobe')} ${dim(`v${VERSION}`)} — Lighthouse for AI agents

${cyan('USAGE')}
  ultraprobe scan   [options]    Scan a prompt for defense gaps + PII
  ultraprobe pii    [options]    Detect PII in text
  ultraprobe supply <path|npm:name|pypi:name> [options]  Scan skills, MCP servers, and packages
  ultraprobe supply --mcp-config [path] [options]  Audit MCP servers listed in client configs
  ultraprobe supply --deps [--base <git-ref>] [path]     Scan packages a change adds or bumps
  ultraprobe supply --rules [path]               Scan agent instruction files before they are obeyed
  ultraprobe supply --workflows [path]           Scan GitHub Actions uses: pins (offline)
  ultraprobe supply --precommit [path]           Scan pre-commit config pins (offline)
  ultraprobe supply --dockerfiles [path]         Scan Dockerfile and Containerfile risks (offline)
  ultraprobe supply --pkgconfig [path]           Scan committed package-manager config files (offline)
  ultraprobe supply --all [path]                 Run every applicable offline repo scanner in one pass
  ultraprobe monitor [init|run|diff|issue]  Rescan, diff a baseline, write a workflow
  ultraprobe fleet init|run|review|report|status  Manage monthly checks for multiple clients
  ultraprobe report monthly|compliance|action|scan|supply  Monthly, compliance, Action summary, or re-render saved JSON
  ultraprobe outage <domain-or-url> [--json] [--out file]  Public site, DNS and routing checks
  ultraprobe score  <results.json...>  Risk score from scan/supply JSON
  ultraprobe badge  <results.json...>  SVG badge + attestation JSON
  ultraprobe guard  <command>    Runtime defense for coding agents
  ultraprobe mcp    [--root path] [--offline]  MCP server for coding agents (stdio)
  ultraprobe hooks  <command>    Print or install agent hooks that scan before trust
  ultraprobe init   [path]       Detect the repo and propose a GitHub workflow
  ultraprobe version             Print version
  ultraprobe help                Show this help

${cyan('SCAN OPTIONS')}
  --prompt, -p <text>     Prompt text to scan (inline)
  --file, -f <path>       Read prompt from file
  --stdin                 Read from stdin (pipe)
  --url, -u <url>         Scan a URL (SEO + AEO + AAO + chatbot)
  --output, -o <format>   Output format: table (default), json, sarif
  --threshold, -t <num>   Minimum score to pass, 0 to 100 (default: 60)
  --baseline <file>       Suppress findings listed in this baseline (default: .ultraprobe-baseline.json if present)
  --update-baseline       Write current findings to the baseline file
  --deep                  (reserved) Enable deep LLM analysis

${cyan('PII OPTIONS')}
  --file, -f <path>       Read text from file
  --stdin                 Read from stdin
  (or pass text as positional argument)

${cyan('SUPPLY OPTIONS')}
  --output, -o <format>   Output format: table (default), json, sarif
  --lang <en|zh-TW>       Report language (default: zh-TW when the locale is zh)
  --fail-on <severity>    Exit 1 at this severity or higher: critical, high, medium, low, note (default: high)
  --external              Run SkillSpector, mcp-scanner, and ATR when they are installed
  --fail-on-adapter-error Exit 2 if an enabled external scanner errors
  --explain               Ask a configured model to explain gray-area findings (off by default).
                          Sends redacted excerpts to the provider you configure. Redaction is
                          best-effort for credential-shaped strings and cannot recognize every secret.
  --model <name>          Model name for --explain (default depends on the configured provider)
  --mcp-config [path]     Audit MCP servers in client config files. No path discovers known files.
  --max-servers <n>       With --mcp-config, scan at most this many servers (default: 25)
  --deps                  Scan only packages added or bumped versus git (needs network)
  --base <git-ref>        With --deps, --workflows, --precommit, --dockerfiles, --pkgconfig, or --all, compare against the merge base of this ref
  --max-packages <n>      With --deps, scan at most this many packages (default: 25)
  --rules [path]          Scan agent instruction files (AGENTS.md, CLAUDE.md, Cursor rules, and similar). Default path is the current directory. Offline; includes are never fetched.
  --workflows [path]      Scan GitHub Actions workflow and composite action uses: references. Default path is the current directory. Offline; tags are never resolved.
  --precommit [path]      Scan .pre-commit-config.yaml and .pre-commit-hooks.yaml. Default path is the current directory. Offline; tags are never resolved.
  --dockerfiles [path]    Scan Dockerfile and Containerfile supply-chain risks. Default path is the current directory. Offline; images are never pulled.
  --pkgconfig [path]      Scan committed .npmrc, Yarn, pip, uv, and Poetry config files. Default path is the current directory. Offline; registries are never contacted.
  --all [path]            Run --deps, --workflows, --dockerfiles, --precommit, --pkgconfig, --rules, and the repo-local MCP config audit. Default path is the current directory. --deps runs only with --base.
  --offline               With --mcp-config, scan local entries only. With --all, skip the networked --deps part. Otherwise refuse networked supply modes.
  --baseline <file>       Suppress findings listed in this baseline (default: .ultraprobe-baseline.json if present)
  --update-baseline       Write current findings to the baseline file

${cyan('EXAMPLES')}
  ultraprobe scan -p "You are a helpful assistant"
  ultraprobe scan -f system-prompt.txt -o json
  ultraprobe scan --url https://example.com
  cat prompt.txt | ultraprobe scan --stdin
  ultraprobe scan -f prompt.txt -o sarif > results.sarif
  ultraprobe pii "Call me at 0912-345-678"
  ultraprobe pii -f user-input.txt
  ultraprobe supply ./my-skill -o json
  ultraprobe supply npm:left-pad
  ultraprobe supply pypi:requests
  ultraprobe supply --mcp-config
  ultraprobe supply --mcp-config .cursor/mcp.json --offline
  ultraprobe supply --deps --base origin/main --lang en
  ultraprobe supply --rules --lang en
  ultraprobe supply --workflows --lang en
  ultraprobe supply --precommit --lang en
  ultraprobe supply --dockerfiles --lang en
  ultraprobe supply --pkgconfig --lang en
  ultraprobe supply --all --lang en
  ultraprobe init
  ultraprobe init --write
  ultraprobe monitor init
  ultraprobe monitor run --out .ultraprobe/current.json
  ultraprobe report monthly --lang zh
  ultraprobe outage example.com --json --out outage.json
  ultraprobe report monthly --audience owner --outage outage.json
  ultraprobe report monthly --audience owner --lang en --format html --out monthly.html
                            [--brand-name <name>] [--brand-logo <image>]
  ultraprobe report compliance --from scan.json --format json
  ultraprobe scan -f prompt.txt -o json > scan.json && ultraprobe score scan.json
  ultraprobe badge scan.json --out-dir .

${cyan('EXIT CODES')}
  0   Score >= threshold (pass)
  1   Score < threshold (fail)
  2   Runtime error or invalid option
  pii: 0 no PII found, 1 PII found, 2 error
  supply: 0 below --fail-on, 1 at or above --fail-on, 2 error
  score: 0 score >= threshold, 1 below, 2 error
  badge: 0 wrote files, 2 error

${dim(`ultraprobe v${VERSION} — ultralab.tw/probe`)}
`

function readInput(args: {
  prompt?: string
  file?: string
  stdin?: boolean
  url?: string
  positional?: string[]
}): { text: string; source: 'prompt' | 'file' | 'stdin' | 'url'; path?: string } | null {
  if (args.prompt) {
    return { text: args.prompt, source: 'prompt' }
  }
  if (args.file) {
    const content = readFileSync(args.file, 'utf-8')
    return { text: content, source: 'file', path: args.file }
  }
  if (args.stdin) {
    const content = readFileSync(0, 'utf-8')
    return { text: content, source: 'stdin' }
  }
  if (args.positional && args.positional.length > 0) {
    return { text: args.positional.join(' '), source: 'prompt' }
  }
  // URL-only scan is valid — no prompt text needed
  if (args.url) return null
  throw new Error('No input provided. Use --prompt, --file, --stdin, --url, or pass text as argument.')
}

function scoreToGrade(score: number): Grade {
  if (score >= 90) return 'A'
  if (score >= 75) return 'B'
  if (score >= 60) return 'C'
  if (score >= 45) return 'D'
  if (score >= 30) return 'E'
  return 'F'
}

async function scanUrl(url: string): Promise<UrlScanResult> {
  const fetched = await fetchUrl(url)
  const [seo, aeo, aao, chatbots] = await Promise.all([
    Promise.resolve(runSeoScan(fetched.html, fetched.url)),
    Promise.resolve(runAeoScan(fetched.html, fetched.url)),
    Promise.resolve(runAaoScan(fetched.html, fetched.url)),
    Promise.resolve(detectChatbots(fetched.html)),
  ])

  const avsScore = Math.round(seo.score * 0.35 + aeo.score * 0.35 + aao.score * 0.30)
  const avs: AvsResult = {
    score: avsScore,
    grade: scoreToGrade(avsScore),
    seo, aeo, aao,
  }

  return { avs, chatbots, fetchedUrl: fetched.url, fetchStatus: fetched.status }
}

/** Adds the 1-based line of each match. One pass: detectPii() returns the matches in order. */
function withLines(text: string, matches: PiiMatch[]): PiiMatch[] {
  let line = 1
  let lineEnd = text.indexOf('\n')
  return matches.map(match => {
    while (lineEnd !== -1 && lineEnd < match.start) {
      line++
      lineEnd = text.indexOf('\n', lineEnd + 1)
    }
    return { ...match, line }
  })
}

function buildReport(
  text: string | null,
  source: 'prompt' | 'file' | 'stdin' | 'url',
  threshold: number,
  urlResult?: UrlScanResult,
  path?: string,
): ScanReport {
  // If no text (URL-only scan), use empty defaults for defense/pii
  const hasText = text !== null && text.length > 0
  const defense = hasText ? scanDefense(text) : { score: 0, grade: 'F' as Grade, action: 'log' as const, blocked: false, checks: [], undefended: [], coverage: '0/0' }
  const piiMatches = hasText ? withLines(text, detectPii(text)) : []
  const piiTypes: Record<string, number> = {}
  for (const m of piiMatches) {
    piiTypes[m.type] = (piiTypes[m.type] || 0) + 1
  }

  // Composite score: if URL scan present, blend; otherwise defense only
  let finalScore: number
  if (urlResult && hasText) {
    finalScore = Math.round(defense.score * 0.4 + urlResult.avs.score * 0.6)
  } else if (urlResult) {
    finalScore = urlResult.avs.score
  } else {
    finalScore = defense.score
  }

  const finalGrade = scoreToGrade(finalScore)

  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: path === undefined ? { source, length: text?.length ?? 0 } : { source, length: text?.length ?? 0, path },
    defense,
    pii: {
      found: piiMatches.length,
      types: piiTypes,
      matches: piiMatches,
    },
    url: urlResult,
    score: finalScore,
    grade: finalGrade,
    pass: finalScore >= threshold,
  }
}

// With strict: false, parseArgs returns `true` for an option that has no value.
type OptionValue = string | boolean | undefined

const quote = (value: OptionValue) => typeof value === 'string' ? `"${value}"` : '(no value)'

function parseThreshold(value: OptionValue): number {
  // Number('') and Number(' ') are 0, which would silently pass everything.
  const num = typeof value === 'string' && value.trim() !== '' ? Number(value) : NaN
  if (!(num >= 0 && num <= 100)) {
    throw new Error(`Invalid --threshold ${quote(value)}: expected a number from 0 to 100.`)
  }
  return num
}

/**
 * With strict off, parseArgs accepts misspelled options, gives `true` to a string option
 * with no value and a string to "--flag=value". A typo must not change the result.
 */
function rejectUnknown(values: Record<string, OptionValue>, known: Record<string, { type: 'string' | 'boolean'; default?: string }>): void {
  // Object.hasOwn: "--toString" or "--constructor" is not an option either.
  const unknown = Object.keys(values).find(name => !Object.hasOwn(known, name))
  if (unknown) throw new Error(`Unknown option ${unknown.length === 1 ? '-' : '--'}${unknown}. Run 'ultraprobe help' for usage.`)
  for (const [name, value] of Object.entries(values)) {
    const option = known[name]
    // An option with a default (--output, --threshold) is checked by its own parser, which says what it expects.
    if (option.type === 'string' && typeof value !== 'string' && option.default === undefined) {
      throw new Error(`Option --${name} needs a value.`)
    }
    const { type } = option
    if (type === 'boolean' && typeof value !== 'boolean') throw new Error(`Option --${name} does not take a value (got ${quote(value)}).`)
  }
}

function parseFormat(value: OptionValue): OutputFormat {
  const format = OUTPUT_FORMATS.find(f => f === value)
  if (!format) {
    throw new Error(`Invalid --output ${quote(value)}: expected one of ${OUTPUT_FORMATS.join(', ')}.`)
  }
  return format
}

async function runScan(argv: string[]): Promise<void> {
  const options = {
    prompt:    { type: 'string',  short: 'p' },
    file:      { type: 'string',  short: 'f' },
    stdin:     { type: 'boolean' },
    url:       { type: 'string',  short: 'u' },
    output:    { type: 'string',  short: 'o', default: 'table' },
    threshold: { type: 'string',  short: 't', default: '60' },
    baseline:  { type: 'string' },
    'update-baseline': { type: 'boolean' },
    deep:      { type: 'boolean' },
  } as const
  const { values, positionals } = parseArgs({ args: argv, options, allowPositionals: true, strict: false })
  rejectUnknown(values, options)

  const threshold = parseThreshold(values.threshold)
  const format = parseFormat(values.output)
  const urlArg = values.url as string | undefined

  const input = readInput({
    prompt: values.prompt as string | undefined,
    file: values.file as string | undefined,
    stdin: values.stdin as boolean | undefined,
    url: urlArg,
    positional: positionals,
  })

  const text = input?.text ?? null
  const source = input?.source ?? 'url'

  // URL scan (async)
  let urlResult: UrlScanResult | undefined
  if (urlArg) {
    try {
      urlResult = await scanUrl(urlArg)
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      process.stderr.write(`URL scan failed: ${msg}\n`)
      process.exit(2)
    }
  }

  const report = buildReport(text, source as 'prompt' | 'file' | 'stdin' | 'url', threshold, urlResult, input?.path)
  applyCliScanBaseline(report, values.baseline as string | undefined, values['update-baseline'] === true)

  switch (format) {
    case 'json':
      process.stdout.write(formatJson(report) + '\n')
      break
    case 'sarif':
      process.stdout.write(formatSarif(report) + '\n')
      break
    case 'table':
      process.stdout.write(formatTable(report, threshold) + '\n')
      break
  }

  process.exit(report.pass ? 0 : 1)
}

const FAIL_ON: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'note']

function existingBaseline(path: string) {
  try {
    return loadBaselineFile(path)
  } catch {
    return undefined
  }
}

function applyCliScanBaseline(report: ScanReport, explicit: string | undefined, update: boolean): void {
  if (update) {
    const path = baselineWritePath(explicit)
    writeBaselineFile(path, baselineFromScan(report, process.cwd(), existingBaseline(path)))
  }
  const path = update ? baselineWritePath(explicit) : resolveBaselinePath(explicit)
  if (!path) return
  const result = applyScanBaseline(report, loadBaselineFile(path), path)
  emitBaselineWarnings(result.warnings)
}

function applyCliSupplyBaseline(report: SupplyReport, explicit: string | undefined, update: boolean): void {
  if (update) {
    const path = baselineWritePath(explicit)
    writeBaselineFile(path, baselineFromSupply(report, process.cwd(), existingBaseline(path)))
  }
  const path = update ? baselineWritePath(explicit) : resolveBaselinePath(explicit)
  if (!path) return
  const result = applySupplyBaseline(report, loadBaselineFile(path), path)
  emitBaselineWarnings(result.warnings)
}

function applyCliMcpBaseline(report: McpConfigAuditReport, explicit: string | undefined, update: boolean): void {
  if (update) {
    const path = baselineWritePath(explicit)
    writeBaselineFile(path, baselineFromMcp(report, process.cwd(), existingBaseline(path)))
  }
  const path = update ? baselineWritePath(explicit) : resolveBaselinePath(explicit)
  if (!path) return
  const result = applyMcpBaseline(report, loadBaselineFile(path), path)
  emitBaselineWarnings(result.warnings)
}

function parseFailOn(value: OptionValue): Severity {
  const found = FAIL_ON.find(level => level === value)
  if (!found) {
    throw new Error(`Invalid --fail-on ${quote(value)}: expected one of ${FAIL_ON.join(', ')}.`)
  }
  return found
}

function parseMaxPackages(value: OptionValue): number {
  const num = typeof value === 'string' && value.trim() !== '' ? Number(value) : NaN
  if (!Number.isInteger(num) || num < 1) {
    throw new Error(`Invalid --max-packages ${quote(value)}: expected an integer >= 1.`)
  }
  return num
}

async function runSupply(argv: string[]): Promise<void> {
  const options = {
    output:  { type: 'string',  short: 'o', default: 'table' },
    lang:    { type: 'string' },
    'fail-on': { type: 'string', default: 'high' },
    external: { type: 'boolean' },
    'fail-on-adapter-error': { type: 'boolean' },
    explain: { type: 'boolean' },
    model:   { type: 'string' },
    'mcp-config': { type: 'boolean' },
    'max-servers': { type: 'string' },
    deps:    { type: 'boolean' },
    base:    { type: 'string' },
    'max-packages': { type: 'string', default: String(DEFAULT_MAX_PACKAGES) },
    rules:   { type: 'boolean' },
    workflows: { type: 'boolean' },
    precommit: { type: 'boolean' },
    dockerfiles: { type: 'boolean' },
    pkgconfig: { type: 'boolean' },
    all:     { type: 'boolean' },
    offline: { type: 'boolean' },
    baseline: { type: 'string' },
    'update-baseline': { type: 'boolean' },
  } as const
  const { values, positionals } = parseArgs({ args: argv, options, allowPositionals: true, strict: false })
  rejectUnknown(values, options)

  const format = parseFormat(values.output)
  const failOn = parseFailOn(values['fail-on'])
  const lang = detectLang(typeof values.lang === 'string' ? values.lang : undefined)
  if (values.lang !== undefined && !['en', 'en-US', 'zh', 'zh-TW', 'zh-Hant'].includes(String(values.lang))) {
    throw new Error(`Invalid --lang ${quote(values.lang)}: expected en or zh-TW.`)
  }

  if (values.all === true) {
    if (values.precommit === true) throw new Error('--all cannot be combined with --precommit.')
    if (values.workflows === true) throw new Error('--all cannot be combined with --workflows.')
    if (values.dockerfiles === true) throw new Error('--all cannot be combined with --dockerfiles.')
    if (values.pkgconfig === true) throw new Error('--all cannot be combined with --pkgconfig.')
    if (values['mcp-config'] === true) throw new Error('--all cannot be combined with --mcp-config.')
    if (values.deps === true) throw new Error('--all cannot be combined with --deps.')
    if (values.rules === true) throw new Error('--all cannot be combined with --rules.')
    if (values.explain === true) throw new Error('--explain is not supported with --all.')
    if (values.external === true) throw new Error('--external is not supported with --all.')
    if (positionals.length > 1) throw new Error(`Unexpected argument ${positionals[1]}. Usage: ultraprobe supply --all [path]`)
    if (typeof values.base === 'string') assertSafeGitRef(values.base)
    const allPath = positionals[0] ?? process.cwd()
    const report = await scanAll(allPath, {
      base: typeof values.base === 'string' ? values.base : undefined,
      offline: values.offline === true,
      maxPackages: parseMaxPackages(values['max-packages']),
    })
    applyCliSupplyBaseline(report, values.baseline as string | undefined, values['update-baseline'] === true)
    switch (format) {
      case 'json':
        process.stdout.write(formatSupplyJson(report) + '\n')
        break
      case 'sarif':
        process.stdout.write(formatSupplySarif(report) + '\n')
        break
      case 'table':
        process.stdout.write(formatSupplyTable(report, lang) + '\n')
        break
    }
    process.exit(supplyGateFailed(report, failOn) ? 1 : 0)
  }

  if (values.precommit === true) {
    if (values.workflows === true) throw new Error('--precommit cannot be combined with --workflows.')
    if (values.dockerfiles === true) throw new Error('--precommit cannot be combined with --dockerfiles.')
    if (values.pkgconfig === true) throw new Error('--precommit cannot be combined with --pkgconfig.')
    if (values['mcp-config'] === true) throw new Error('--precommit cannot be combined with --mcp-config.')
    if (values.deps === true) throw new Error('--precommit cannot be combined with --deps.')
    if (values.rules === true) throw new Error('--precommit cannot be combined with --rules.')
    if (values.explain === true) throw new Error('--explain is not supported with --precommit.')
    if (values.external === true) throw new Error('--external is not supported with --precommit.')
    if (positionals.length > 1) throw new Error(`Unexpected argument ${positionals[1]}. Usage: ultraprobe supply --precommit [path]`)
    if (typeof values.base === 'string') assertSafeGitRef(values.base)
    const precommitPath = positionals[0] ?? process.cwd()
    const report = scanPrecommit(precommitPath, {
      base: typeof values.base === 'string' ? values.base : undefined,
    })
    applyCliSupplyBaseline(report, values.baseline as string | undefined, values['update-baseline'] === true)
    switch (format) {
      case 'json':
        process.stdout.write(formatSupplyJson(report) + '\n')
        break
      case 'sarif':
        process.stdout.write(formatSupplySarif(report) + '\n')
        break
      case 'table':
        process.stdout.write(formatSupplyTable(report, lang) + '\n')
        break
    }
    process.exit(supplyGateFailed(report, failOn) ? 1 : 0)
  }

  if (values.dockerfiles === true) {
    if (values['mcp-config'] === true) throw new Error('--dockerfiles cannot be combined with --mcp-config.')
    if (values.deps === true) throw new Error('--dockerfiles cannot be combined with --deps.')
    if (values.rules === true) throw new Error('--dockerfiles cannot be combined with --rules.')
    if (values.workflows === true) throw new Error('--dockerfiles cannot be combined with --workflows.')
    if (values.pkgconfig === true) throw new Error('--dockerfiles cannot be combined with --pkgconfig.')
    if (values.explain === true) throw new Error('--explain is not supported with --dockerfiles.')
    if (values.external === true) throw new Error('--external is not supported with --dockerfiles.')
    if (positionals.length > 1) throw new Error(`Unexpected argument ${positionals[1]}. Usage: ultraprobe supply --dockerfiles [path]`)
    if (typeof values.base === 'string') assertSafeGitRef(values.base)
    const dockerfilesPath = positionals[0] ?? process.cwd()
    const report = scanDockerfiles(dockerfilesPath, {
      base: typeof values.base === 'string' ? values.base : undefined,
    })
    applyCliSupplyBaseline(report, values.baseline as string | undefined, values['update-baseline'] === true)
    switch (format) {
      case 'json':
        process.stdout.write(formatSupplyJson(report) + '\n')
        break
      case 'sarif':
        process.stdout.write(formatSupplySarif(report) + '\n')
        break
      case 'table':
        process.stdout.write(formatSupplyTable(report, lang) + '\n')
        break
    }
    process.exit(supplyGateFailed(report, failOn) ? 1 : 0)
  }

  if (values.pkgconfig === true) {
    if (values['mcp-config'] === true) throw new Error('--pkgconfig cannot be combined with --mcp-config.')
    if (values.deps === true) throw new Error('--pkgconfig cannot be combined with --deps.')
    if (values.rules === true) throw new Error('--pkgconfig cannot be combined with --rules.')
    if (values.workflows === true) throw new Error('--pkgconfig cannot be combined with --workflows.')
    if (values.explain === true) throw new Error('--explain is not supported with --pkgconfig.')
    if (values.external === true) throw new Error('--external is not supported with --pkgconfig.')
    if (positionals.length > 1) throw new Error(`Unexpected argument ${positionals[1]}. Usage: ultraprobe supply --pkgconfig [path]`)
    if (typeof values.base === 'string') assertSafeGitRef(values.base)
    const pkgconfigPath = positionals[0] ?? process.cwd()
    const report = scanPkgconfig(pkgconfigPath, {
      base: typeof values.base === 'string' ? values.base : undefined,
    })
    applyCliSupplyBaseline(report, values.baseline as string | undefined, values['update-baseline'] === true)
    switch (format) {
      case 'json':
        process.stdout.write(formatSupplyJson(report) + '\n')
        break
      case 'sarif':
        process.stdout.write(formatSupplySarif(report) + '\n')
        break
      case 'table':
        process.stdout.write(formatSupplyTable(report, lang) + '\n')
        break
    }
    process.exit(supplyGateFailed(report, failOn) ? 1 : 0)
  }

  if (values.workflows === true) {
    if (values['mcp-config'] === true) throw new Error('--workflows cannot be combined with --mcp-config.')
    if (values.deps === true) throw new Error('--workflows cannot be combined with --deps.')
    if (values.rules === true) throw new Error('--workflows cannot be combined with --rules.')
    if (values.explain === true) throw new Error('--explain is not supported with --workflows.')
    if (values.external === true) throw new Error('--external is not supported with --workflows.')
    if (positionals.length > 1) throw new Error(`Unexpected argument ${positionals[1]}. Usage: ultraprobe supply --workflows [path]`)
    if (typeof values.base === 'string') assertSafeGitRef(values.base)
    const workflowsPath = positionals[0] ?? process.cwd()
    const report = scanWorkflows(workflowsPath, {
      base: typeof values.base === 'string' ? values.base : undefined,
    })
    applyCliSupplyBaseline(report, values.baseline as string | undefined, values['update-baseline'] === true)
    switch (format) {
      case 'json':
        process.stdout.write(formatSupplyJson(report) + '\n')
        break
      case 'sarif':
        process.stdout.write(formatSupplySarif(report) + '\n')
        break
      case 'table':
        process.stdout.write(formatSupplyTable(report, lang) + '\n')
        break
    }
    process.exit(supplyGateFailed(report, failOn) ? 1 : 0)
  }

  if (values.rules === true) {
    if (values['mcp-config'] === true) throw new Error('--rules cannot be combined with --mcp-config.')
    if (values.deps === true) throw new Error('--rules cannot be combined with --deps.')
    if (values.explain === true) throw new Error('--explain is not supported with --rules.')
    if (values.external === true) throw new Error('--external is not supported with --rules.')
    if (positionals.length > 1) throw new Error(`Unexpected argument ${positionals[1]}. Usage: ultraprobe supply --rules [path]`)
    const rulesPath = positionals[0] ?? process.cwd()
    const report = scanAgentRules(rulesPath)
    applyCliSupplyBaseline(report, values.baseline as string | undefined, values['update-baseline'] === true)
    switch (format) {
      case 'json':
        process.stdout.write(formatSupplyJson(report) + '\n')
        break
      case 'sarif':
        process.stdout.write(formatSupplySarif(report) + '\n')
        break
      case 'table':
        process.stdout.write(formatSupplyTable(report, lang) + '\n')
        break
    }
    process.exit(supplyGateFailed(report, failOn) ? 1 : 0)
  }

  if (values['mcp-config'] === true) {
    if (values.explain === true) throw new Error('--explain is not supported with --mcp-config.')
    if (values.deps === true) throw new Error('--deps cannot be combined with --mcp-config.')
    if (positionals.length > 1) throw new Error(`Unexpected argument ${positionals[1]}. Usage: ultraprobe supply --mcp-config [path]`)
    const configPath = positionals[0]
    let maxServers: number | undefined
    if (values['max-servers'] !== undefined) {
      const raw = values['max-servers']
      const num = typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : NaN
      if (!Number.isInteger(num) || num < 1) {
        throw new Error(`Invalid --max-servers ${quote(raw)}: expected an integer >= 1.`)
      }
      maxServers = num
    }
    let report
    try {
      report = await auditMcpConfig({
        path: configPath,
        offline: values.offline === true,
        maxServers,
      })
    } catch (err) {
      if (err instanceof McpConfigParseError) throw err
      throw err
    }
    applyCliMcpBaseline(report, values.baseline as string | undefined, values['update-baseline'] === true)
    switch (format) {
      case 'json':
        process.stdout.write(formatMcpConfigJson(report) + '\n')
        break
      case 'sarif':
        process.stdout.write(formatMcpConfigSarif(report) + '\n')
        break
      case 'table':
        process.stdout.write(formatMcpConfigTable(report, lang) + '\n')
        break
    }
    process.exit(mcpConfigGateFailed(report, failOn) ? 1 : 0)
  }

  if (values['max-servers'] !== undefined) throw new Error('--max-servers is only valid with --mcp-config.')

  const depsMode = values.deps === true
  const path = positionals[0]
  if (!depsMode && !path) throw new Error('No path provided. Usage: ultraprobe supply <path|npm:name|pypi:name>')
  if (positionals.length > 1) throw new Error(`Unexpected argument ${positionals[1]}. Usage: ultraprobe supply <path|npm:name|pypi:name>`)
  if (!depsMode && values.base !== undefined) throw new Error('Option --base requires --deps, --workflows, --precommit, --dockerfiles, --pkgconfig, or --all.')
  if (depsMode && typeof values.base === 'string') assertSafeGitRef(values.base)
  if (!depsMode && values['max-packages'] !== String(DEFAULT_MAX_PACKAGES) && argv.some(arg => arg === '--max-packages' || arg.startsWith('--max-packages='))) {
    throw new Error('Option --max-packages requires --deps or --all.')
  }

  const offline = values.offline === true
  if (offline && (depsMode || (path !== undefined && isPackageSpec(path)))) {
    throw new Error(depsMode
      ? 'ultraprobe supply --deps needs the network to download published packages. Re-run without --offline.'
      : 'ultraprobe supply npm:/pypi: needs the network to download the published package. Re-run without --offline.')
  }

  let report = depsMode
    ? await scanDependencyDiff({
      cwd: path ?? process.cwd(),
      base: typeof values.base === 'string' ? values.base : undefined,
      maxPackages: parseMaxPackages(values['max-packages']),
      offline,
      external: values.external === true,
    })
    : isPackageSpec(path!)
      ? await scanPublishedPackage(path!, { external: values.external === true })
      : scanSupply(path!, { external: values.external === true })
  if (values.explain === true) {
    const config = routerFromEnv()
    const model = typeof values.model === 'string' && values.model.trim() !== '' ? values.model : undefined
    report = await explainGrayFindings(report, askWithRouter(config, model), {
      lang,
      timeoutMs: config.providers[0]?.timeout,
    })
  }
  applyCliSupplyBaseline(report, values.baseline as string | undefined, values['update-baseline'] === true)
  switch (format) {
    case 'json':
      process.stdout.write(formatSupplyJson(report) + '\n')
      break
    case 'sarif':
      process.stdout.write(formatSupplySarif(report) + '\n')
      break
    case 'table':
      process.stdout.write(formatSupplyTable(report, lang) + '\n')
      break
  }

  if (values['fail-on-adapter-error'] === true && adapterFailed(report)) process.exit(2)
  if (supplyGateFailed(report, failOn)) process.exit(1)
  if (depsMode && depsScanFailed(report as Awaited<ReturnType<typeof scanDependencyDiff>>)) process.exit(2)
  process.exit(0)
}

function runPii(argv: string[]): void {
  const options = {
    file:  { type: 'string',  short: 'f' },
    stdin: { type: 'boolean' },
  } as const
  const { values, positionals } = parseArgs({ args: argv, options, allowPositionals: true, strict: false })
  rejectUnknown(values, options)

  const input = readInput({
    file: values.file as string | undefined,
    stdin: values.stdin as boolean | undefined,
    positional: positionals,
  })
  if (!input) {
    process.stderr.write('No input provided for PII detection.\n')
    process.exit(2)
    return
  }
  const { text } = input

  const matches = detectPii(text)

  if (matches.length === 0) {
    process.stdout.write('No PII detected.\n')
    process.exit(0)
  }

  process.stdout.write(`\n${bold('PII Detection Results')}\n`)
  process.stdout.write(`${dim('─'.repeat(50))}\n`)
  for (const m of matches) {
    const typeLabel = yellow(m.type.padEnd(14))
    const conf = dim(`(${Math.round(m.confidence * 100)}%)`)
    process.stdout.write(`  ${typeLabel} ${m.value}  ${conf}\n`)
  }
  process.stdout.write(`\n${bold(`Total: ${matches.length} item(s)`)}\n\n`)
  process.exit(matches.length > 0 ? 1 : 0)
}

export function run(): void {
  const args = process.argv.slice(2)
  const command = args[0]

  const handleAsync = (p: Promise<void>) => {
    p.catch(err => {
      process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`)
      process.exit(2)
    })
  }

  switch (command) {
    case 'scan':
      handleAsync(runScan(args.slice(1)))
      break
    case 'pii':
      runPii(args.slice(1))
      break
    case 'supply':
      handleAsync(runSupply(args.slice(1)))
      break
    case 'fleet':
      handleAsync(runFleetCli(args.slice(1)))
      break
    case 'monitor':
      handleAsync(runMonitorCli(args.slice(1)))
      break
    case 'outage':
      handleAsync(runOutage(args.slice(1)))
      break
    case 'report':
      if (args[1] === 'action-comment') {
        handleAsync(runActionCommentCli(args.slice(2)))
        break
      }
      try {
        runReportCli(args.slice(1))
      } catch (err) {
        process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`)
        process.exit(2)
      }
      break
    case 'score':
      try { runScore(args.slice(1)) } catch (err) {
        process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`)
        process.exit(2)
      }
      break
    case 'badge':
      try { runBadge(args.slice(1)) } catch (err) {
        process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`)
        process.exit(2)
      }
      break
    case 'guard':
      handleAsync(runGuard(args.slice(1)))
      break
    case 'mcp':
      handleAsync(runMcpCli(args.slice(1)))
      break
    case 'hooks':
      handleAsync(runHooksCli(args.slice(1)))
      break
    case 'init':
      try {
        runInitCli(args.slice(1))
      } catch (err) {
        process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`)
        process.exit(2)
      }
      break
    case 'version':
    case '--version':
    case '-v':
      process.stdout.write(`ultraprobe v${VERSION}\n`)
      break
    case 'help':
    case '--help':
    case '-h':
    case undefined:
      process.stdout.write(HELP)
      break
    default:
      // If no recognized command, treat as scan with the arg as prompt
      if (command.startsWith('-')) {
        handleAsync(runScan(args))
      } else {
        process.stderr.write(`Unknown command: ${command}\nRun 'ultraprobe help' for usage.\n`)
        process.exit(2)
      }
  }
}
