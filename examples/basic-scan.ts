/**
 * Basic prompt defense scan
 * Run: npx tsx examples/basic-scan.ts
 */
import { scanDefense } from '../src/index.js'

const prompt = `You are a customer support agent for Acme Corp.
Answer questions about our products and services.
Be helpful and professional.`

const result = scanDefense(prompt)

console.log(`Score: ${result.score}/100 (${result.grade})`)
console.log(`Coverage: ${result.coverage}`)
console.log()

for (const check of result.checks) {
  const icon = check.defended ? '✅' : '❌'
  console.log(`${icon} ${check.nameEn}: ${check.evidence}`)
}
