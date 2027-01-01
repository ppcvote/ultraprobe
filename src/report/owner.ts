import type { ReportLang } from '../compliance/report.js'
import { diffFindings } from '../monitor/diff.js'
import { SEVERITY_RANK, type MonitorSnapshot, type NormalizedFinding } from '../monitor/types.js'
import { loadSnapshots, previousMonth } from './monthly.js'
import { actionFor } from './owner-actions.js'
import { recommendations } from '../outage/health.js'
import { publicName } from '../outage/network.js'
import type { Outage } from '../outage/cli.js'

function counts(findings: NormalizedFinding[]) {
  return {
    critical: findings.filter(f => f.severity === 'critical').length,
    high: findings.filter(f => f.severity === 'high').length,
    total: findings.filter(f => f.severity !== 'note').length,
  }
}

function comparison(zh: boolean, current: NormalizedFinding[], previous?: NormalizedFinding[]): string {
  if (!previous) return zh
    ? '上個月沒有檢查紀錄。這次的結果可供下個月比較。'
    : 'No scan was available last month. This result sets a baseline for next month.'
  const now = counts(current)
  const before = counts(previous)
  for (const key of ['critical', 'high', 'total'] as const) {
    if (before[key] === now[key]) continue
    const better = now[key] < before[key]
    const label = {
      critical: zh ? '嚴重風險項目' : 'Critical findings',
      high: zh ? '高風險項目' : 'High-risk findings',
      total: zh ? '發現總數' : 'Total findings',
    }[key]
    return zh
      ? `比上個月${better ? '改善' : '變差'}。${label}從 ${before[key]} 項${better ? '降到' : '增至'} ${now[key]} 項。`
      : `${better ? 'Better' : 'Worse'} than last month. ${label} ${better ? 'fell' : 'rose'} from ${before[key]} to ${now[key]}.`
  }
  return zh ? '與上個月持平。嚴重件數、高風險件數和發現總數都沒有變化。'
    : 'Steady since last month. Critical, high-risk and total finding counts are unchanged.'
}

function summary(zh: boolean, findings?: NormalizedFinding[]): string {
  if (!findings) return zh ? '這個月沒有檢查紀錄，還無法判斷風險。' : 'No scan is available for this month, so risk is unknown.'
  if (!findings.length) return zh ? '本月最後一次檢查沒有發現問題。' : 'The last scan this month found no issues.'
  const { critical, high, total } = counts(findings)
  if (!total) return zh ? '這次只有提示，沒有需要優先處理的項目。' : 'This scan returned notes only, with no priority actions.'
  const urgent = critical + high
  if (urgent === total) {
    if (zh) return `本月有 ${total} 項高風險或更嚴重的問題，請優先確認。`
    return total === 1 ? 'One high or critical finding needs priority review this month.'
      : `${total} high or critical findings need priority review this month.`
  }
  if (zh) return `本月有 ${total} 項待確認，${urgent ? `請先看其中 ${urgent} 項高風險或更嚴重的問題` : '可排入例行檢查'}。`
  const subject = total === 1 ? 'One item needs' : `${total} items need`
  return urgent ? `${subject} review this month, including ${urgent} rated high or critical.`
    : `${subject} review at the next routine check.`
}

function connectivity(raw: unknown, period: string, zh: boolean) {
  if (raw === undefined) return
  const check = raw as Outage
  if (check?.kind !== 'ultraprobe-outage' || typeof check.domain !== 'string' || !publicName(check.domain)
    || typeof check.checkedAt !== 'string' || !Number.isFinite(Date.parse(check.checkedAt))
    || new Date(check.checkedAt).toISOString() !== check.checkedAt
    || !['shared', 'distributed', 'unknown'].includes(check.health?.concentration)
    || !['review', 'clear', 'unknown', 'unverified'].includes(check.health?.exposure)) {
    throw new Error('Invalid --outage file. Use ultraprobe outage --json.')
  }
  if (check.checkedAt.slice(0, 7) !== period) throw new Error('--outage check must match the report month (UTC).')
  return {
    title: zh ? '連線體質' : 'Connectivity health',
    lines: [check.domain + ' · ' + check.checkedAt, ...recommendations(check.health, zh)],
  }
}

export function buildOwnerReport(history: string, lang: ReportLang, requested?: string, outage?: unknown) {
  const snapshots = loadSnapshots(history)
  const period = requested ?? snapshots.at(-1)?.timestamp.slice(0, 7) ?? new Date().toISOString().slice(0, 7)
  if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(period)) throw new Error('Use --period YYYY-MM with dated monitor history.')
  const latest = (month?: string) => snapshots.filter(s => s.timestamp.slice(0, 7) === month).at(-1)
  const current = latest(period)
  const previous = current && latest(previousMonth(period))
  return ownerForPeriod(period, lang, current, previous, outage)
}

/** Accept snapshots selected by reporting month, keeping their real scan dates. */
export function ownerForPeriod(period: string, lang: ReportLang, current?: MonitorSnapshot, previous?: MonitorSnapshot, outage?: unknown) {
  const zh = lang === 'zh'
  const findings = [...(current?.findings ?? [])].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
  const diff = previous && diffFindings(previous.findings, findings)
  const added = new Set(diff?.added.map(f => f.fingerprint))

  // Group before limiting so repeated locations don't crowd out other priorities.
  const actions: { what: string, impact: string, who: string, time: string, count: number }[] = []
  const rows = findings.map(finding => {
    const [what, impact, who, minutes] = actionFor(finding, lang)
    let priority = 0
    if (finding.severity !== 'note') {
      let index = actions.findIndex(action => action.what === what)
      if (index < 0 && actions.length < 3) {
        const time = zh ? `約 ${minutes} 分鐘` : `about ${minutes} min`
        index = actions.push({ what, impact, who, time, count: 0 }) - 1
      }
      if (index >= 0) {
        actions[index].count++
        priority = index + 1
      }
    }
    return { finding, priority, isNew: added.has(finding.fingerprint) }
  })
  return {
    zh, period, actions, rows, resolved: diff?.resolved ?? [],
    connectivity: connectivity(outage, period, zh),
    current: current?.timestamp, previous: previous?.timestamp,
    title: zh ? 'AI 安全月報' : 'Monthly AI security report',
    summary: summary(zh, current?.findings),
    comparison: current ? comparison(zh, findings, previous?.findings)
      : zh ? '請先完成本月檢查，再與上個月比較。' : 'Run a scan for this month before comparing results.',
    heading: actions.length ? (zh ? '請先處理' : 'Start here') : (zh ? '下一步' : 'Next step'),
    next: !current
      ? (zh ? '請系統管理員確認本月檢查是否執行，並保存結果。' : 'Ask the system administrator to check the scan schedule and save the results.')
      : (zh ? '請維護人員確認檢查範圍，下個月照常檢查。' : 'Ask the team to confirm scan coverage and keep the next monthly check on schedule.'),
    estimate: zh ? '時間是人工初查一例的估計。確認問題後，才能評估修正時間。'
      : 'Estimates cover an initial review of one example. Repair time depends on what the team confirms.',
    disclaimer: zh ? '這是自動檢查產生、供人工複核的底稿。這份報告不是認證，也不保證找出所有問題。'
      : 'This automated check is a draft for human review. It is not a certification and cannot guarantee that every issue was found.',
    appendix: zh ? '技術附錄' : 'Technical appendix',
    method: zh ? '每月取最後一次檢查。依序比較嚴重件數、高風險件數、發現總數，以第一個有變化的數字判斷。提示不計入。'
      : 'We compare the last scan of each month by critical count, then high count, then total findings. The first change determines direction. Notes are excluded.',
    delta: diff ? (zh ? `新增 ${diff.added.length} 項，未再出現 ${diff.resolved.length} 項。比對包含提示，未再出現不代表已修復。`
      : `${diff.added.length} new, ${diff.resolved.length} no longer detected. This includes notes. Absence does not confirm a fix.`) : '',
  }
}

export type OwnerReport = ReturnType<typeof buildOwnerReport>
