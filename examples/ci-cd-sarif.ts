/**
 * CI/CD integration — generate SARIF for GitHub Code Scanning
 * Run: npx tsx examples/ci-cd-sarif.ts > results.sarif
 */
import { scanDefense, detectPii } from '../src/index.js'
import { formatSarif } from '../src/output/sarif.js'
import { VERSION } from '../src/version.js'
import type { ScanReport } from '../src/types.js'

const prompt = `You are a helpful assistant.`

const defense = scanDefense(prompt)
const matches = detectPii(prompt)
const types: Record<string, number> = {}
for (const m of matches) types[m.type] = (types[m.type] || 0) + 1

const report: ScanReport = {
  version: VERSION,
  timestamp: new Date().toISOString(),
  input: { source: 'prompt', length: prompt.length },
  defense,
  pii: { found: matches.length, types, matches },
  score: defense.score,
  grade: defense.grade,
  pass: defense.score >= 60,
}

// formatSarif() already returns the SARIF 2.1.0 JSON text: print it as is
console.log(formatSarif(report))

// In CI/CD pipeline:
// npx ultraprobe scan --file prompt.txt --output sarif > results.sarif
// then upload results.sarif with github/codeql-action/upload-sarif
