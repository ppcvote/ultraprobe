import { join } from 'node:path'
import { SEVERITY_RANK, type NormalizedFinding } from '../monitor/types.js'
import { ownerForPeriod } from '../report/owner.js'
import { formatOwnerHtml, html } from '../report/owner-format.js'
import { active, pending } from './evidence.js'
import { json, save, type Client } from './files.js'
import { message, prior, readMonth } from './history.js'

export function report(c: Client, month: string, name?: string, logo?: string, color?: string) {
  const scan = readMonth(c, month)?.scan
  if (!scan) throw new Error('Run a successful scan before creating a report.')
  const previous = prior(c, month)
  const current = active(scan)
  const owner = ownerForPeriod(month, c.lang, current, previous && active(previous))
  const todo = scan.findings.filter(pending).length
  const confirmed = scan.findings.filter(f => f.decision === 'confirmed').length
  const excluded = scan.findings.length - current.findings.length
  const zh = owner.zh
  const review = zh
    ? `人工覆核尚有 ${todo} 項待確認，已確認屬實 ${confirmed} 項，排除誤報 ${excluded} 項。`
    : `${todo} ${todo === 1 ? 'item' : 'items'} awaiting human review. Confirmed findings: ${confirmed}. False positives excluded: ${excluded}.`
  const urgent = current.findings.filter(high).length
  const priority = zh ? `本月有 ${urgent} 項高風險或更嚴重的問題，請優先處理。`
    : `High or critical findings to address first: ${urgent}.`
  owner.summary = (urgent ? priority + ' ' : !scan.findings.length ? owner.summary + ' ' : '') + review
  owner.disclaimer = zh ? '這份月報是自動檢查的初稿，請你在分享前覆核結果與檢查範圍。'
    : 'This automated report is a draft. Check its findings and coverage before sharing.'
  if (scan.notes.length) owner.summary += zh
    ? `另有 ${scan.notes.length} 則掃描備註，請檢查掃描範圍。`
    : `Check coverage for ${scan.notes.length} scan notes.`
  for (const row of owner.rows) {
    if (row.finding.severity === 'note') continue
    const label = 'decision' in row.finding && row.finding.decision === 'confirmed'
      ? (zh ? '屬實' : 'Confirmed') : (zh ? '待確認' : 'Pending')
    row.finding = { ...row.finding, title: label + ' · ' + row.finding.title }
  }
  const file = join(c.dir, month + '.html')
  save(file, formatOwnerHtml(owner, name ? name + ' · ' + c.name : c.name, logo, color))
  return file
}

function high(f: NormalizedFinding) {
  return SEVERITY_RANK[f.severity] >= SEVERITY_RANK.high
}

function status(c: Client, month: string) {
  const blank = { id: c.id, name: c.name, pending: null, high: null, newHigh: null, previousHigh: null, change: null }
  try {
    const data = readMonth(c, month)
    const before = prior(c, month)
    const earlier = before && new Set(active(before).findings.filter(high).map(f => f.fingerprint))
    const previousHigh = earlier?.size ?? null
    if (!data?.scan) return { ...blank, previousHigh, state: data ? 'failed' : 'missing', error: data?.error }
    const now = active(data.scan).findings.filter(high)
    return {
      id: c.id, name: c.name, state: 'done', pending: data.scan.findings.filter(pending).length,
      high: now.length, previousHigh, change: earlier ? now.length - earlier.size : null,
      newHigh: earlier ? now.filter(f => !earlier.has(f.fingerprint)).length : null,
    }
  } catch (err) {
    return { ...blank, state: 'failed', error: message(err) }
  }
}

export function dashboard(clients: Client[], month: string, format: string, zh: boolean) {
  const rows = clients.map(c => status(c, month))
  if (format === 'json') return json({ month, clients: rows })
  const labels = zh ? ['客戶代號', '名稱', '掃描', '待確認', '新增高風險', '本月高風險', '上月高風險', '增減']
    : ['ID', 'Client', 'Scan', 'Pending', 'New high+', 'High+', 'Last high+', 'Change']
  const states: Record<string, string> = { done: '完成', failed: '失敗', missing: '未執行' }
  const values = rows.map(r => [
    r.id, r.name, zh ? states[r.state] : r.state, r.pending, r.newHigh, r.high, r.previousHigh,
    r.change && r.change > 0 ? '+' + r.change : r.change,
  ].map(v => String(v ?? '?')))
  const title = zh ? `${month} 客戶檢查總表` : `Monthly checks · ${month}`
  const note = zh ? '高風險含嚴重項目，已排除誤報。問號表示缺少可比較的資料。'
    : 'High+ includes critical findings and excludes false positives. A question mark means data is unavailable.'
  if (format === 'table') {
    const table = [labels, ...values]
    const width = (s: string) => s.replace(/[\u3000-\u9fff\uff01-\uff60]/g, '  ').length
    const widths = labels.map((_, i) => table.reduce((max, row) => Math.max(max, width(row[i])), 0))
    const lines = table.map(row => row.map((cell, i) => {
      const pad = ' '.repeat(widths[i] - width(cell))
      return i < 3 ? cell + pad : pad + cell
    }).join('  '))
    return [title, ...lines, note, ''].join('\n')
  }
  const cells = (row: string[], tag: string) => row.map(v => `<${tag}>${html(v)}</${tag}>`).join('')
  return `<!doctype html>
<html lang="${zh ? 'zh-Hant' : 'en'}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>${title}</title><style>
body{font:1rem/1.5 system-ui,sans-serif;color:#172f43;background:#edf2f4;margin:4vw}
main{max-width:76rem;margin:auto}h1{font-size:1.6rem}div{overflow:auto}
table{border-collapse:collapse;width:100%;background:white;font-variant-numeric:tabular-nums}
th,td{padding:.6rem .8rem;text-align:right;border-bottom:1px solid #d3dfe4}
:is(th,td):nth-child(-n+3){text-align:left}th{white-space:nowrap;background:#096860;color:white}
.warn td:nth-child(3),.todo td:nth-child(4){font-weight:bold;color:#963700}
@media print{body{margin:0;background:white;font-size:9pt}th{background:white;color:black}td,th{padding:3pt}}
</style></head><body><main><h1>${title}</h1><div><table><thead><tr>${cells(labels, 'th')}</tr></thead>
<tbody>${values.map((row, i) => `<tr class="${rows[i].state !== 'done' ? 'warn' : rows[i].pending ? 'todo' : ''}">${cells(row, 'td')}</tr>`).join('\n')}</tbody>
</table></div><p>${note}</p></main></body></html>
`
}
