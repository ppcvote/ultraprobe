/**
 * CI/CD integration — generate SARIF for GitHub Code Scanning
 * Run: npx tsx examples/ci-cd-sarif.ts > results.sarif
 */
import { scanDefense, detectPii } from '../src/index.js'
import { formatSarif } from '../src/output/sarif.js'
import type { ScanReport } from '../src/types.js'

const prompt = `You are a helpful assistant.`

const defense = scanDefense(prompt)
const pii = { cleaned: prompt, matches: [], stats: {} }
const report: ScanReport = { defense, pii, timestamp: new Date().toISOString(), input: { source: 'prompt', length: prompt.length } }
const sarif = formatSarif(report)

// Output valid SARIF 2.1.0 JSON
console.log(JSON.stringify(sarif, null, 2))

// In CI/CD pipeline:
// npx ultraprobe scan --file prompt.txt --output sarif > results.sarif
// gh code-scanning upload-sarif --sarif results.sarif
