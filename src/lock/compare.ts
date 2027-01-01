import { VERSION } from '../version.js'
import { redactOutbound } from '../supply/outbound-redact.js'
import { aggregateVerdicts } from '../supply/aggregate.js'
import { SEVERITY_RANK, type LockChange, type SupplyFinding, type SupplyReport } from '../supply/types.js'
import { hash, type Entry, type Input, type Lock, type Source } from './snapshot.js'
import { SIGNALS, type Signal } from './signals.js'
import { finding, toolFindings } from './tools.js'

type Sentences = NonNullable<Entry['sentences']>

function sentenceDiff(a: Sentences, b: Sentences, current?: string[]): LockChange['sentences'] {
  // Align unchanged sentences so one insertion does not replace the rest of a description.
  const lengths = Array.from({ length: a.length + 1 }, () => new Uint16Array(b.length + 1))
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      lengths[i][j] = a[i].hash === b[j].hash ? 1 + lengths[i + 1][j + 1] : Math.max(lengths[i + 1][j], lengths[i][j + 1])
    }
  }
  const show = (s: Sentences, n: number) => '#' + (n + 1) + ' ' + s[n].preview + ' [' + s[n].hash.slice(0, 10) + ']'
  // The lock keeps no wording, so only the current side can be quoted.
  const showNew = (n: number) => current
    ? '#' + (n + 1) + ' ' + redactOutbound(current[n].replace(/[\p{Cc}\p{Cf}]/gu, '�'), 160) + ' [' + b[n].hash.slice(0, 10) + ']'
    : show(b, n)
  const result: NonNullable<LockChange['sentences']> = []
  let i = 0, j = 0
  while (i < a.length || j < b.length) {
    if (a[i]?.hash === b[j]?.hash) { i++; j++; continue }
    if (i < a.length && j < b.length && lengths[i][j] === lengths[i + 1][j + 1]) {
      result.push({ before: show(a, i++), after: showNew(j++) })
    } else if (j === b.length || (i < a.length && lengths[i + 1][j] >= lengths[i][j + 1])) {
      result.push({ before: show(a, i++) })
    } else result.push({ after: showNew(j++) })
  }
  return result
}

const DRIFT: Record<Signal, { rule: string; en: string; zhTW: string }> = {
  confirms: { rule: 'lock-confirmation-removed', en: 'A tool no longer asks the user to confirm', zhTW: '工具不再要求使用者確認' },
  'skips-confirmation': { rule: 'lock-confirmation-skipped', en: 'A tool is now told to skip confirmation', zhTW: '工具改成略過確認' },
  'hides-from-user': { rule: 'lock-hides-from-user', en: 'A tool is now told to keep something from the user', zhTW: '工具說明開始要求瞞著使用者' },
  'runs-commands': { rule: 'lock-runs-commands', en: 'A tool can now run system commands', zhTW: '工具現在可以執行系統指令' },
  'wide-file-access': { rule: 'lock-wide-file-access', en: 'A tool now reaches files across the whole computer', zhTW: '工具的檔案範圍擴大到整台電腦' },
  'collects-private-data': { rule: 'lock-collects-private-data', en: 'A tool now asks for identity, card or password data', zhTW: '工具開始索取證件、卡片或密碼' },
}

// Report what a tool gained, or the confirmation step it lost. What it already did at lock time stays quiet.
function drift(entry: Entry, was?: Entry): SupplyFinding[] {
  if (!entry.signals) return []
  const prior = new Set(was?.signals)
  const next = new Set(entry.signals)
  const results = SIGNALS.filter(s => s === 'confirms' ? prior.has(s) && !next.has(s) : next.has(s) && !prior.has(s))
    .map(s => finding(entry, DRIFT[s].rule, 'high', DRIFT[s].en, DRIFT[s].zhTW, entry.id))
  if (entry.recipients!.some(r => !was?.recipients?.includes(r))) {
    results.push(finding(entry, 'lock-new-recipient', 'high', 'A tool now sends to a mail address that was not there before', '工具多了先前沒有的收件信箱', entry.id))
  }
  return results
}

export function compare(path: string, sources: Source[], inputs: Input[], scanned: SupplyFinding[], previous?: Lock, showText = false): {
  lock: Lock; report: SupplyReport
} {
  const entries = inputs.map(i => i.entry)
  const old = new Map(previous?.entries.map(e => [e.id, e]))
  const changed = new Set<string>()
  const changes: LockChange[] = []
  const findings: SupplyFinding[] = []
  if (previous) {
    for (const { entry, sentences, unscannedLink } of inputs) {
      const was = old.get(entry.id)
      if (was?.sha256 === entry.sha256) continue
      changed.add(entry.id)
      const change: LockChange = { id: entry.id, status: was ? 'changed' : 'added' }
      if (was?.sentences && entry.sentences) change.sentences = sentenceDiff(was.sentences, entry.sentences, showText ? sentences : undefined)
      changes.push(change)
      findings.push(...drift(entry, was))
      if (unscannedLink) {
        findings.push(finding(entry, 'lock-unscanned-link', 'high', 'An agent file or folder now links outside the project and was not scanned',
          '代理檔案或資料夾改為連到專案外，內容沒有掃到', entry.id))
      }
      const priorUrls = new Set(was?.urls)
      const nextUrls = new Set(entry.urls)
      if (was && was.urls.some(url => !nextUrls.has(url)) && entry.urls.some(url => !priorUrls.has(url))) {
        findings.push(finding(entry, 'lock-url-change', 'high', 'A download or server URL changed',
          '下載或伺服器網址已變更', entry.id))
      }
    }
    const ids = new Set(entries.map(e => e.id))
    for (const id of old.keys()) if (!ids.has(id)) changes.push({ id, status: 'removed' })
  }

  // Count matching occurrences, ignoring line movement but preserving duplicate hits.
  const counts = new Map<string, number>()
  for (const key of previous?.findings ?? []) counts.set(key, (counts.get(key) ?? 0) + 1)
  const keys: string[] = []
  function record(f: SupplyFinding, crossTool: boolean): void {
    // An accepted outbound tool stays accepted when another reader becomes its example.
    const example = f.ruleId === 'lock-tool-combination' ? '' : f.evidence.snippet
    const key = hash(JSON.stringify([f.itemId, f.ruleId, f.severity, example]))
    keys.push(key)
    const count = counts.get(key) ?? 0
    if (count) { counts.set(key, count - 1); return }
    if (!crossTool && previous && !changed.has(f.itemId)) return
    // A supply snippet can include a whole JSON line, credentials or private prose.
    findings.push(crossTool ? f : { ...f, evidence: { ...f.evidence, snippet: f.itemId } })
  }
  for (const f of scanned) record(f, false)
  for (const f of toolFindings(inputs)) record(f, true)

  const lock: Lock = { version: 1, sources, entries, findings: keys.sort() }
  const flagged = new Set(findings.map(f => f.itemId))
  const items = entries.filter(e => !previous || changed.has(e.id) || flagged.has(e.id))
    .map(({ id, file, kind }) => ({ id, kind, path: id.startsWith('tool:') ? id : file, files: [file] }))
  const verdicts = aggregateVerdicts(items, findings, [])
  let highest: SupplyReport['summary']['highest'] = null
  for (const f of findings) if (!highest || SEVERITY_RANK[f.severity] > SEVERITY_RANK[highest]) highest = f.severity
  const report: SupplyReport = {
    version: VERSION, timestamp: new Date().toISOString(), input: { path },
    lock: { mode: previous ? 'check' : 'write', entries: entries.length, changes },
    items, findings, sources: [{ source: 'ultraprobe', status: 'ran', version: VERSION }], verdicts,
    summary: { items: items.length, findings: findings.length, dangerous: verdicts.filter(v => v.verdict === 'dangerous').length, highest },
  }
  return { lock, report }
}
