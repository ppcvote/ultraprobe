/**
 * ultraprobe — deterministic risk-score formula
 * Starts at 100 (safer). Every deduction or credit is a ledger line tied
 * to a finding or an exposure / control factor.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { Grade, Severity } from '../types.js'
import type {
  ExposureFactors, IngestedInput, LedgerLine, NormalizedFinding, ScoreReport, TriState, UnderwritingSummary,
} from './types.js'
import { DISCLAIMER, SCORE_RULES_VERSION } from './types.js'
import { emptyExposure } from './ingest.js'
import { VERSION } from '../version.js'

export const FINDING_BASE: Record<Severity, number> = {
  critical: 12,
  high: 6,
  medium: 3,
  low: 1,
  note: 0,
}

export const FINDING_CAP = 80

export const EXPOSURE_POINTS = {
  shell: 8,
  network: 6,
  credentials: 10,
  mcpEach: 2,
  mcpCap: 10,
  unpinned: 6,
  undeclared: 5,
  missingGuard: 6,
  missingCi: 4,
  guardCredit: 4,
  ciCredit: 3,
} as const

export function scoreToGrade(score: number): Grade {
  if (score >= 90) return 'A'
  if (score >= 75) return 'B'
  if (score >= 60) return 'C'
  if (score >= 45) return 'D'
  if (score >= 30) return 'E'
  return 'F'
}

function agreementMultiplier(sourceCount: number): number {
  if (sourceCount >= 3) return 1.5
  if (sourceCount === 2) return 1.25
  return 1
}

function mergeFindings(inputs: IngestedInput[]): NormalizedFinding[] {
  const byId = new Map<string, NormalizedFinding>()
  for (const input of inputs) {
    for (const finding of input.findings) {
      const prev = byId.get(finding.id)
      if (!prev) {
        byId.set(finding.id, { ...finding })
        continue
      }
      if (rank(finding.severity) > rank(prev.severity)) prev.severity = finding.severity
      if (finding.lowConfidence === false) prev.lowConfidence = false
    }
  }
  return [...byId.values()].sort((a, b) => a.id.localeCompare(b.id))
}

function rank(severity: Severity): number {
  return { critical: 4, high: 3, medium: 2, low: 1, note: 0 }[severity]
}

function resolveExposure(
  declared: Partial<ExposureFactors>,
  inputs: IngestedInput[],
): { exposure: ExposureFactors; origin: ScoreReport['exposureOrigin'] } {
  const exposure = emptyExposure()
  const origin: ScoreReport['exposureOrigin'] = {
    shell: 'unknown', network: 'unknown', credentials: 'unknown', mcpServers: 'unknown',
    unpinnedDependencies: 'unknown', guard: 'unknown', ciScanning: 'unknown',
  }

  const inferred: Partial<ExposureFactors> = {}
  const seenInputs = new Set<string>()
  let mcp = 0
  for (const input of inputs) {
    if (seenInputs.has(input.sha256)) continue
    seenInputs.add(input.sha256)
    mcp += input.mcpItemCount
    for (const [key, value] of Object.entries(input.inferred) as Array<[keyof ExposureFactors, ExposureFactors[keyof ExposureFactors]]>) {
      if (key === 'mcpServers') continue
      if (value === true) inferred[key] = true as never
    }
  }
  if (mcp > 0) inferred.mcpServers = mcp

  const keys: Array<keyof ExposureFactors> = [
    'shell', 'network', 'credentials', 'mcpServers', 'unpinnedDependencies', 'guard', 'ciScanning',
  ]
  for (const key of keys) {
    if (declared[key] !== undefined) {
      exposure[key] = declared[key] as never
      origin[key] = declared[key] === 'unknown' ? 'unknown' : 'declared'
    } else if (inferred[key] !== undefined) {
      exposure[key] = inferred[key] as never
      origin[key] = 'inferred'
    }
  }
  return { exposure, origin }
}

function findingPoints(finding: NormalizedFinding): number {
  const base = FINDING_BASE[finding.severity]
  if (finding.lowConfidence) return Math.max(1, Math.round(base / 2))
  return base
}

function underwritingOf(
  findings: NormalizedFinding[],
  exposure: ExposureFactors,
  origin: ScoreReport['exposureOrigin'],
): UnderwritingSummary {
  const keyExposures: UnderwritingSummary['keyExposures'] = []
  const controlsInPlace: UnderwritingSummary['controlsInPlace'] = []
  const recommendedControls: UnderwritingSummary['recommendedControls'] = []

  const critical = findings.filter(f => f.severity === 'critical')
  const high = findings.filter(f => f.severity === 'high')
  if (critical.length > 0) {
    keyExposures.push({
      en: `${critical.length} critical finding(s), including ${critical.slice(0, 3).map(f => f.ruleId).join(', ')}.`,
      zhTW: `${critical.length} 項嚴重發現，包括 ${critical.slice(0, 3).map(f => f.ruleId).join('、')}。`,
    })
  }
  if (high.length > 0) {
    keyExposures.push({
      en: `${high.length} high-severity finding(s).`,
      zhTW: `${high.length} 項高風險發現。`,
    })
  }
  if (exposure.shell === true) keyExposures.push({ en: 'The agent has shell or code-execution access.', zhTW: '此代理具有 shell 或程式執行權限。' })
  if (exposure.network === true) keyExposures.push({ en: 'The agent has network access.', zhTW: '此代理具有網路存取。' })
  if (exposure.credentials === true) keyExposures.push({ en: 'The agent can reach credentials or secrets.', zhTW: '此代理可接觸憑證或機密。' })
  if (typeof exposure.mcpServers === 'number' && exposure.mcpServers > 0) {
    keyExposures.push({
      en: `${exposure.mcpServers} MCP server(s) are in scope.`,
      zhTW: `範圍內有 ${exposure.mcpServers} 個 MCP 伺服器。`,
    })
  }
  if (exposure.unpinnedDependencies === true) {
    keyExposures.push({ en: 'Dependencies are unpinned.', zhTW: '相依套件未鎖定版本。' })
  }
  const undeclared = (['shell', 'network', 'credentials'] as const).filter(k => exposure[k] === 'unknown')
  if (undeclared.length > 0) {
    keyExposures.push({
      en: `unknown exposure, declare to remove: ${undeclared.join(', ')}.`,
      zhTW: `未知曝險，聲明後即可移除此扣分：${undeclared.join('、')}。`,
    })
  }
  if (keyExposures.length === 0) {
    keyExposures.push({ en: 'No material exposure was identified in the supplied inputs.', zhTW: '所提供的輸入未指出重大曝險。' })
  }

  if (exposure.guard === true) {
    controlsInPlace.push({ en: 'Runtime guard / protection is present.', zhTW: '已具備執行期防護。' })
  }
  if (exposure.ciScanning === true) {
    controlsInPlace.push({ en: 'CI scanning is present.', zhTW: '已具備 CI 掃描。' })
  }
  if (exposure.shell === false) controlsInPlace.push({ en: 'Shell access is declared absent.', zhTW: '已聲明無 shell 權限。' })
  if (exposure.network === false) controlsInPlace.push({ en: 'Network access is declared absent.', zhTW: '已聲明無網路存取。' })
  if (exposure.credentials === false) controlsInPlace.push({ en: 'Credential access is declared absent.', zhTW: '已聲明無法接觸憑證。' })
  if (controlsInPlace.length === 0) {
    controlsInPlace.push({ en: 'No compensating control was attested.', zhTW: '尚未聲明任何補償控制。' })
  }

  if (critical.length + high.length > 0) {
    recommendedControls.push({
      en: 'Remediate critical and high findings, then re-scan before relying on this score.',
      zhTW: '先修補嚴重與高風險發現，再重新掃描後才依據此分數。',
    })
  }
  if (exposure.guard !== true) {
    recommendedControls.push({
      en: 'Put a runtime guard in front of tool calls (PII redaction, defense scan, block on low score).',
      zhTW: '在工具呼叫前加上執行期防護（個資遮罩、防禦掃描、低分即阻擋）。',
    })
  }
  if (exposure.ciScanning !== true) {
    recommendedControls.push({
      en: 'Scan prompts, skills, and MCP descriptions in CI and fail the build below the agreed threshold.',
      zhTW: '在 CI 掃描提示詞、技能與 MCP 描述，低於約定門檻即失敗。',
    })
  }
  if (exposure.credentials === true || exposure.credentials === 'unknown') {
    recommendedControls.push({
      en: 'Keep secrets out of prompts and skill files; scope credentials to the minimum the agent needs.',
      zhTW: '提示詞與技能檔不要放入機密；憑證權限縮到代理所需的最小範圍。',
    })
  }
  if (typeof exposure.mcpServers === 'number' && exposure.mcpServers > 2) {
    recommendedControls.push({
      en: 'Review each MCP server independently and drop servers the agent does not need.',
      zhTW: '逐一審查每個 MCP 伺服器，移除代理不需要的伺服器。',
    })
  }
  if (exposure.unpinnedDependencies !== false) {
    recommendedControls.push({
      en: 'Pin skill, MCP, and package versions; re-verify when any pinned input changes.',
      zhTW: '鎖定技能、MCP 與套件版本；任一鎖定輸入變更時重新驗證。',
    })
  }
  if (origin.shell === 'unknown' || origin.network === 'unknown') {
    recommendedControls.push({
      en: 'unknown exposure, declare to remove: attest shell, network, and credential access in an exposure file.',
      zhTW: '未知曝險，聲明後即可移除此扣分：請在曝險檔聲明 shell、網路與憑證權限。',
    })
  }

  return { keyExposures, controlsInPlace, recommendedControls }
}

export interface ScoreOptions {
  timestamp: string
  declared?: Partial<ExposureFactors>
}

/** Compute a risk score from already-ingested inputs. Pure and deterministic. */
export function computeScore(inputs: IngestedInput[], options: ScoreOptions): ScoreReport {
  const findings = mergeFindings(inputs)
  const { exposure, origin } = resolveExposure(options.declared ?? {}, inputs)
  const ledger: LedgerLine[] = []
  const notes = inputs.flatMap(i => i.notes)

  const groups = new Map<string, NormalizedFinding[]>()
  for (const finding of findings) {
    const list = groups.get(finding.agreementKey) ?? []
    list.push(finding)
    groups.set(finding.agreementKey, list)
  }

  let findingDeduction = 0
  for (const finding of findings) {
    const points = findingPoints(finding)
    findingDeduction += points
    ledger.push({
      id: `finding:${finding.id}`,
      kind: 'finding',
      points: -points,
      findingId: finding.id,
      sources: [finding.source],
      reason: {
        en: `${finding.severity} finding ${finding.ruleId} from ${finding.source}${finding.lowConfidence ? ' (low confidence, half weight)' : ''}.`,
        zhTW: `來自 ${finding.source} 的${finding.severity}發現 ${finding.ruleId}${finding.lowConfidence ? '（低信心，權重減半）' : ''}。`,
      },
    })
  }

  for (const [key, group] of [...groups.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const sources = [...new Set(group.map(f => f.source))].sort()
    if (sources.length < 2) continue
    const top = [...group].sort((a, b) => rank(b.severity) - rank(a.severity) || a.id.localeCompare(b.id))[0]
    const extra = Math.round(FINDING_BASE[top.severity] * (agreementMultiplier(sources.length) - 1))
    if (extra <= 0) continue
    findingDeduction += extra
    ledger.push({
      id: `agreement:${key}`,
      kind: 'agreement',
      points: -extra,
      findingId: top.id,
      sources,
      reason: {
        en: `${sources.length} independent sources agree on ${key} (${sources.join(', ')}); agreement weight applied.`,
        zhTW: `${sources.length} 個獨立來源同意 ${key}（${sources.join('、')}），已套用同意加權。`,
      },
    })
  }

  if (findingDeduction > FINDING_CAP) {
    const refund = findingDeduction - FINDING_CAP
    ledger.push({
      id: 'cap:findings',
      kind: 'cap',
      points: refund,
      reason: {
        en: `Finding deductions capped at ${FINDING_CAP} so exposure factors still affect the score.`,
        zhTW: `發現扣分上限為 ${FINDING_CAP}，讓曝險因子仍能影響分數。`,
      },
    })
    findingDeduction = FINDING_CAP
  }

  const deductExposure = (factor: string, points: number, en: string, zhTW: string) => {
    ledger.push({ id: `exposure:${factor}`, kind: 'exposure', points: -points, factor, reason: { en, zhTW } })
  }

  if (exposure.shell === true) deductExposure('shell', EXPOSURE_POINTS.shell, 'Agent has shell or code-execution access.', '代理具有 shell 或程式執行權限。')
  if (exposure.network === true) deductExposure('network', EXPOSURE_POINTS.network, 'Agent has network access.', '代理具有網路存取。')
  if (exposure.credentials === true) deductExposure('credentials', EXPOSURE_POINTS.credentials, 'Agent can access credentials or secrets.', '代理可存取憑證或機密。')
  if (typeof exposure.mcpServers === 'number' && exposure.mcpServers > 0) {
    const points = Math.min(EXPOSURE_POINTS.mcpCap, exposure.mcpServers * EXPOSURE_POINTS.mcpEach)
    deductExposure('mcpServers', points, `${exposure.mcpServers} MCP server(s) in scope (−${EXPOSURE_POINTS.mcpEach} each, cap ${EXPOSURE_POINTS.mcpCap}).`, `範圍內有 ${exposure.mcpServers} 個 MCP 伺服器（每個 −${EXPOSURE_POINTS.mcpEach}，上限 ${EXPOSURE_POINTS.mcpCap}）。`)
  }
  if (exposure.unpinnedDependencies === true) deductExposure('unpinned', EXPOSURE_POINTS.unpinned, 'Unpinned dependencies.', '相依套件未鎖定版本。')

  const undeclaredCore = (['shell', 'network', 'credentials'] as const).some(k => exposure[k] === 'unknown')
  if (undeclaredCore) {
    deductExposure('undeclared', EXPOSURE_POINTS.undeclared, 'unknown exposure, declare to remove', '未知曝險，聲明後即可移除此扣分')
  }

  if (exposure.guard === true) {
    ledger.push({
      id: 'control:guard', kind: 'control', points: EXPOSURE_POINTS.guardCredit, factor: 'guard',
      reason: { en: 'Runtime guard / protection is present.', zhTW: '已具備執行期防護。' },
    })
  } else {
    deductExposure('missingGuard', EXPOSURE_POINTS.missingGuard, 'Runtime guard / protection is absent or not attested.', '執行期防護不存在或尚未聲明。')
  }

  if (exposure.ciScanning === true) {
    ledger.push({
      id: 'control:ci', kind: 'control', points: EXPOSURE_POINTS.ciCredit, factor: 'ciScanning',
      reason: { en: 'CI scanning is present.', zhTW: '已具備 CI 掃描。' },
    })
  } else {
    deductExposure('missingCi', EXPOSURE_POINTS.missingCi, 'CI scanning is absent or not attested.', 'CI 掃描不存在或尚未聲明。')
  }

  const raw = 100 + ledger.reduce((sum, line) => sum + line.points, 0)
  let score = raw
  if (raw > 100) {
    ledger.push({
      id: 'clamp:max', kind: 'clamp', points: 100 - raw,
      reason: { en: 'Score cannot exceed 100.', zhTW: '分數上限為 100。' },
    })
    score = 100
  } else if (raw < 0) {
    ledger.push({
      id: 'clamp:min', kind: 'clamp', points: -raw,
      reason: { en: 'Score cannot go below 0.', zhTW: '分數下限為 0。' },
    })
    score = 0
  }

  return {
    schema: 'ultraprobe.score.v1',
    version: VERSION,
    rulesVersion: SCORE_RULES_VERSION,
    timestamp: options.timestamp,
    score,
    grade: scoreToGrade(score),
    formula: {
      start: 100,
      findingCap: FINDING_CAP,
      grades: { A: '90-100', B: '75-89', C: '60-74', D: '45-59', E: '30-44', F: '0-29' },
    },
    exposure,
    exposureOrigin: origin,
    findings,
    ledger,
    underwriting: underwritingOf(findings, exposure, origin),
    inputs: inputs.map(i => ({ path: i.path, sha256: i.sha256, kind: i.kind })),
    notes,
    disclaimer: DISCLAIMER,
  }
}

export function isTriState(value: unknown): value is TriState {
  return value === true || value === false || value === 'unknown'
}
