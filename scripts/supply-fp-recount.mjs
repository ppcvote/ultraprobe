#!/usr/bin/env node
/**
 * Recount supply high/critical findings.
 * The December 2026 review store contains report.md and data.csv only.
 * Pass a directory of downloaded sample trees to rescan them:
 *   npx tsx scripts/supply-fp-recount.mjs /path/to/samples
 * With no argument, the script scans the regression fixtures.
 */
import { readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { scanSupply } from '../src/supply/scan.ts'

const root = process.argv[2] ?? new URL('../tests/fixtures/supply', import.meta.url).pathname
const entries = statSync(root).isDirectory() ? readdirSync(root) : [root]
let highCritical = 0
let scanned = 0
for (const name of entries) {
  const path = name === root ? root : join(root, name)
  const report = scanSupply(path, { external: false })
  scanned++
  const serious = report.findings.filter(f => f.severity === 'high' || f.severity === 'critical')
  if (serious.length > 0) highCritical++
  console.log(`${serious.length > 0 ? 'HIGH' : 'ok  '} ${name} ${serious.length}`)
}
console.log(`scanned ${scanned}`)
console.log(`high_or_critical_items ${highCritical}`)
console.log('review_baseline_ultraprobe_high_critical 37')
