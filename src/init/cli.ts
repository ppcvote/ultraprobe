/**
 * ultraprobe init — one-command project setup.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { parseArgs } from 'node:util'
import { detectLang } from '../supply/report.js'
import type { HookAgent } from '../hooks/snippet.js'
import { applyInit, type InitPlan } from './plan.js'
import { formatDetection, initMessages, type InitLang } from './messages.js'

const HELP = `ultraprobe init — detect the repository and propose a GitHub workflow

USAGE
  ultraprobe init [path] [--write] [--force] [--hooks claude-code|codex|cursor]
                  [--lang en|zh-TW] [-o table|json]

Default is a dry run that prints exactly what would be written.
--write writes files. An existing file is left alone unless --force, which backs it up first.
--hooks is opt-in and delegates to ultraprobe hooks. Init stays offline.
`

type OptionValue = string | boolean | undefined

function rejectUnknown(values: Record<string, OptionValue>, known: Record<string, unknown>): void {
  const unknown = Object.keys(values).find(name => !Object.hasOwn(known, name))
  if (unknown) throw new Error(`Unknown option --${unknown}. Run 'ultraprobe init --help' for usage.`)
}

function parseAgent(value: OptionValue): HookAgent | undefined {
  if (value === undefined) return undefined
  if (value === 'claude-code' || value === 'codex' || value === 'cursor') return value
  throw new Error(`Invalid --hooks ${JSON.stringify(value)}: expected claude-code, codex, or cursor.`)
}

function parseFormat(value: OptionValue): 'table' | 'json' {
  if (value === undefined || value === 'table') return 'table'
  if (value === 'json') return 'json'
  throw new Error(`Invalid --output ${JSON.stringify(value)}: expected table or json.`)
}

function parseLang(value: OptionValue): InitLang {
  if (value !== undefined && !['en', 'en-US', 'zh', 'zh-TW', 'zh-Hant'].includes(String(value))) {
    throw new Error(`Invalid --lang ${JSON.stringify(value)}: expected en or zh-TW.`)
  }
  return detectLang(typeof value === 'string' ? value : undefined)
}

function jsonPlan(plan: InitPlan): unknown {
  return {
    dryRun: plan.dryRun,
    write: plan.write,
    force: plan.force,
    lang: plan.lang,
    root: plan.root,
    detected: {
      instructionFiles: plan.detected.instructionFiles,
      mcpConfigs: plan.detected.mcpConfigs,
      manifests: plan.detected.manifests,
      lockfiles: plan.detected.lockfiles,
      workflows: plan.detected.workflows,
      dockerfiles: plan.detected.dockerfiles,
      precommitFiles: plan.detected.precommitFiles,
      pkgconfigFiles: plan.detected.pkgconfigFiles,
      existingWorkflow: plan.detected.existingWorkflow,
    },
    inputs: plan.inputs,
    actionRef: plan.actionRef,
    files: plan.files.map(file => ({
      path: file.path,
      action: file.action,
      backupPath: file.backupPath,
      content: file.content,
    })),
    hooks: plan.hooks === null ? null : {
      agent: plan.hooks.agent,
      mode: plan.hooks.mode,
      install: plan.hooks.install,
      snippet: plan.hooks.snippet,
    },
    wrote: plan.wrote,
  }
}

function formatTable(plan: InitPlan): string {
  const m = initMessages(plan.lang)
  const lines: string[] = [
    m.title,
    `${m.path}: ${plan.root}`,
    plan.dryRun ? m.dryRun : (plan.wrote.length > 0 ? m.wrote : m.skipped),
    '',
    ...formatDetection(plan.detected, plan.lang),
  ]
  if (!plan.inputs['scan-deps'] && plan.detected.instructionFiles.length === 0 && plan.detected.mcpConfigs.length === 0 && plan.detected.workflows.length === 0 && plan.detected.dockerfiles.length === 0 && plan.detected.precommitFiles.length === 0 && plan.detected.pkgconfigFiles.length === 0) {
    lines.push(`  ${m.fallbackRules}`)
  }
  if (plan.inputs['scan-workflows']) {
    lines.push(`  ${m.enabledWorkflows}`)
  }
  if (plan.inputs['scan-dockerfiles']) {
    lines.push(`  ${m.enabledDockerfiles}`)
  }
  if (plan.inputs['scan-precommit']) {
    lines.push(`  ${m.enabledPrecommit}`)
  }
  if (plan.inputs['scan-pkgconfig']) {
    lines.push(`  ${m.enabledPkgconfig}`)
  }
  lines.push('')
  for (const file of plan.files) {
    if (file.action === 'skip-exists') {
      lines.push(`${file.path} ${m.existsSkip}`)
    } else {
      lines.push(`${plan.dryRun ? m.wouldWrite : m.wroteFile} ${file.path}:`)
    }
    if (file.backupPath) {
      lines.push(`${plan.dryRun ? m.backupWould : m.backup}: ${file.backupPath}`)
    }
    lines.push('-----')
    lines.push(file.content.replace(/\n$/, ''))
    lines.push('-----')
    lines.push('')
  }
  if (plan.hooks) {
    lines.push(`${m.hooks}: ${plan.hooks.agent}`)
    if (plan.hooks.mode === 'print') {
      lines.push(m.hooksPrintOnly)
      if (plan.hooks.snippet) lines.push(plan.hooks.snippet.trimEnd())
    } else if (plan.hooks.install) {
      lines.push(plan.hooks.install.diff.trimEnd())
      if (plan.hooks.install.backupPath) {
        lines.push(`${plan.dryRun ? m.backupWould : m.backup}: ${plan.hooks.install.backupPath}`)
      }
    }
    lines.push('')
  }
  if (plan.dryRun) lines.push(m.passWrite)
  return `${lines.join('\n')}\n`
}

export function runInitCli(argv: string[]): void {
  if (argv[0] === 'help' || argv[0] === '--help' || argv[0] === '-h') {
    process.stdout.write(HELP)
    return
  }
  const options = {
    write: { type: 'boolean' },
    force: { type: 'boolean' },
    hooks: { type: 'string' },
    lang: { type: 'string' },
    output: { type: 'string', short: 'o', default: 'table' },
    help: { type: 'boolean', short: 'h' },
  } as const
  const { values, positionals } = parseArgs({ args: argv, options, allowPositionals: true, strict: false })
  rejectUnknown(values, options)
  if (values.help === true) {
    process.stdout.write(HELP)
    return
  }
  if (positionals.length > 1) {
    throw new Error(`Unexpected argument ${positionals[1]}. Usage: ultraprobe init [path]`)
  }
  if (typeof values.hooks !== 'string' && values.hooks !== undefined) {
    throw new Error('Option --hooks needs a value.')
  }

  const plan = applyInit({
    path: positionals[0],
    write: values.write === true,
    force: values.force === true,
    hooks: parseAgent(values.hooks),
    lang: parseLang(values.lang),
  })
  const format = parseFormat(values.output)
  if (format === 'json') process.stdout.write(`${JSON.stringify(jsonPlan(plan), null, 2)}\n`)
  else process.stdout.write(formatTable(plan))
}
