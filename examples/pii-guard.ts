/**
 * PII detection + guard round-trip
 * Run: npx tsx examples/pii-guard.ts
 */
import { guard, createGuard } from '../src/index.js'

// 1. One-liner guard
const messages = [
  { role: 'system' as const, content: 'You are an insurance advisor.' },
  { role: 'user' as const, content: '幫我分析王小明的保單，email: wang@gmail.com，電話 0912-345-678' },
]

const result = guard(messages)

console.log('=== Cleaned Messages ===')
for (const msg of result.messages) {
  console.log(`[${msg.role}]: ${msg.content}`)
}

console.log('\n=== PII Found ===')
for (const match of result.pii.matches) {
  console.log(`  ${match.type}: "${match.value}" → "${match.replacement}"`)
}

// 2. Restore round-trip
const g = createGuard({ pii: { mode: 'redact' } })
const scan = g.scan(messages)

const fakeAiResponse = `建議通知 [NAME_1]，透過 [EMAIL_1] 寄送更新文件。`
const restored = g.restore(fakeAiResponse, scan.vault)

console.log('\n=== Restore Round-Trip ===')
console.log(`AI response:  ${fakeAiResponse}`)
console.log(`Restored:     ${restored}`)
