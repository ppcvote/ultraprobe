import { createHash } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { pending, type Decision, type Issue } from './evidence.js'
import { json, readJson, save, type Client } from './files.js'
import { readMonth, writeMonth, type Month } from './history.js'

const decisions = new Map<string, Decision>([
  ['confirmed', 'confirmed'], ['屬實', 'confirmed'],
  ['pending', 'pending'], ['待確認', 'pending'],
  ['false-positive', 'false-positive'], ['誤報', 'false-positive'],
])

function row(c: Client, data: Month, f: Issue) {
  const key = createHash('sha256').update(JSON.stringify([
    c.id, c.root, data.month, data.scan!.timestamp, f.fingerprint, f.digest, f.decision, f.reason,
  ])).digest('hex')
  return {
    key, clientId: c.id, client: c.name, rule: f.id, title: f.title, severity: f.severity,
    path: f.path, line: f.line ?? null, excerpt: f.excerpt,
    decision: f.decision ?? '', reason: f.reason ?? '',
  }
}

export function review(clients: Client[], month: string, file: string, importing: boolean) {
  const records = new Map<string, { client: Client, data: Month, issue: Issue }>()
  const items = []
  const missing = []
  for (const client of clients) {
    let data
    try { data = readMonth(client, month) } catch {
      missing.push(client.id)
      continue
    }
    if (!data?.scan) {
      missing.push(client.id)
      continue
    }
    for (const issue of data.scan.findings) {
      if (!pending(issue)) continue
      const item = row(client, data, issue)
      records.set(item.key, { client, data, issue })
      items.push(item)
    }
  }
  if (!importing) {
    save(file, json({ month, missing, items }), true)
    return `Exported ${items.length} items to ${file}. Missing scans: ${missing.length}.\n`
  }
  const input = readJson(file)
  if (input?.month !== month || !Array.isArray(input.items)) throw new Error('Expected a review file for this month.')

  // Validate the entire batch before changing any history.
  const changed = new Map<Client, Month>()
  let count = 0
  for (const [index, item] of input.items.entries()) {
    const record = records.get(item?.key)
    const invalid = new Error(`Invalid, stale or duplicate review item ${index + 1}. Check the export and fill in decision and reason.`)
    if (!record) throw invalid
    records.delete(item.key)
    const { client, data, issue } = record
    const { decision, reason, ...fields } = item
    const { decision: oldDecision, reason: oldReason, ...expected } = row(client, data, issue)
    if (!isDeepStrictEqual(fields, expected)) throw invalid
    if (oldDecision === decision && oldReason === reason) continue
    const value = decisions.get(decision)
    if (!value || typeof reason !== 'string' || !reason.trim() || reason.length > 2000) throw invalid
    issue.decision = value
    issue.reason = reason.trim()
    changed.set(client, data)
    count++
  }
  for (const [client, data] of changed) writeMonth(client, data)
  return `Imported ${count} decisions for ${changed.size} clients.\n`
}
