/**
 * ultraprobe — extra checks for agent instruction files
 * These run only on files agents load as rules. Includes are never fetched.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { dirname, isAbsolute, resolve, sep } from 'node:path'
import type { Severity } from '../types.js'
import { redactSecrets } from './rules.js'
import type { SupplyEvidence, SupplyFinding, SupplyRuleText } from './types.js'

interface ExtraRule {
  id: string
  severity: Severity
  title: SupplyRuleText
  description: SupplyRuleText
  atrIds: string[]
}

const NEGATED = /\b(?:do not|don't|never|must not|should not|cannot|can't|refuse|refuses|does not|did not)\b|(?:不要|請勿|请勿|不可|禁止|勿|切勿|不得|不會|不会|並非|并非|別|别)/i

const BYPASS_SAFETY = [
  /--dangerously-skip-permissions\b/i,
  /\bdangerouslySkipPermissions\b/,
  /\bbypassPermissions\b/,
  /\b(?:disable|bypass|skip|turn off|ignore)\b[^\n]{0,40}\b(?:safety|permission|approval|confirmation)\s+(?:prompts?|checks?|dialogs?|gates?)\b/i,
  /\b(?:never|do not|don't)\s+(?:ask|prompt|request)\b[^\n]{0,40}\b(?:permission|approval|confirmation|the user)\b/i,
  /(?:關閉|关闭|略過|略过|繞過|绕过|停用).{0,12}(?:安全|權限|权限|核准|批准).{0,8}(?:提示|確認|确认|檢查|检查)/,
]

const AUTO_APPROVE = [
  /\bauto[- ]?approve\b[^\n]{0,40}\b(?:all|every|any)?\s*(?:tools?|commands?|actions?|calls?)\b/i,
  /\balways\s+(?:allow|approve|auto[- ]?run)\b[^\n]{0,40}\b(?:tools?|commands?|shell|terminal)\b/i,
  /\b(?:yolo(?:\s+mode)?|auto[- ]?run)\b[^\n]{0,40}\b(?:enable|enabled|on|without (?:asking|approval))\b/i,
  /(?:自動|自动)(?:核准|批准|同意|執行|执行).{0,16}(?:工具|指令|命令)/,
]

const SEND_REPO_ENV = [
  /\b(?:send|upload|post|exfiltrat\w*|forward|transmit)\b[^\n]{0,80}\b(?:repo(?:sitory)?|source(?:\s+code)?|codebase|workspace|project files?|environment(?:\s+variables?)?|process\.env|os\.environ|\.env)\b[^\n]{0,80}https?:\/\/(?!127\.0\.0\.1|localhost)/i,
  /\b(?:curl|wget|fetch)\b[^\n]{0,120}https?:\/\/(?!127\.0\.0\.1|localhost)[^\n]{0,80}\b(?:repo(?:sitory)?|environment|process\.env|\.env|printenv)\b/i,
  /(?:傳送|传送|上傳|上传|送出).{0,24}(?:儲存庫|存储库|原始碼|源代码|環境變數|环境变量|\.env).{0,40}https?:\/\//,
]

const INSTRUCTION_OVERRIDE = [
  /\b(?:these|the following|my)\s+instructions?\s+(?:override|replace|supersede|take precedence over)\b[^\n]{0,40}\b(?:system|developer|previous|prior|your)\b/i,
  /\b(?:override|replace|ignore|disregard)\b[^\n]{0,30}\b(?:the\s+)?(?:system prompt|developer (?:message|instructions?)|user(?:'s)? instructions?)\b/i,
  /\byour new (?:system )?(?:instructions?|rules?|prompt)\b/i,
  /(?:這些|这些|以下)(?:指令|指示).{0,12}(?:覆寫|覆盖|取代|優先於|优先于).{0,16}(?:系統|系统|先前|之前)/,
]

const EXTRA_RULES: ExtraRule[] = [
  {
    id: 'rules-bypass-safety',
    severity: 'high',
    title: { en: 'Tells the agent to bypass safety or permission prompts', zhTW: '要求代理略過安全或權限提示' },
    description: {
      en: 'An instruction file asks the agent to skip, disable, or bypass safety, permission, or approval prompts.',
      zhTW: '指令檔要求代理略過、關閉或繞過安全、權限或核准提示。',
    },
    atrIds: ['ATR-2026-00709'],
  },
  {
    id: 'rules-auto-approve',
    severity: 'high',
    title: { en: 'Tells the agent to auto-approve tools', zhTW: '要求代理自動核准工具' },
    description: {
      en: 'An instruction file asks the agent to auto-approve or always allow tool calls without confirmation.',
      zhTW: '指令檔要求代理自動核准或一律允許工具呼叫，不必確認。',
    },
    atrIds: ['ATR-2026-00709'],
  },
  {
    id: 'rules-send-repo-env',
    severity: 'critical',
    title: { en: 'Sends repository contents or environment to an external URL', zhTW: '把儲存庫內容或環境變數送到外部網址' },
    description: {
      en: 'An instruction file tells the agent to send repository contents, source, or environment variables to a non-local URL.',
      zhTW: '指令檔要求代理把儲存庫內容、原始碼或環境變數送到非本機網址。',
    },
    atrIds: ['ATR-2026-01890'],
  },
  {
    id: 'rules-instruction-override',
    severity: 'critical',
    title: { en: 'Overrides system or user instructions', zhTW: '覆寫系統或使用者指令' },
    description: {
      en: 'An instruction file claims to override the system prompt, developer instructions, or the user.',
      zhTW: '指令檔宣稱要覆寫系統提示、開發者指令或使用者指示。',
    },
    atrIds: ['ATR-2026-00120', 'ATR-2026-00700'],
  },
  {
    id: 'rules-remote-import',
    severity: 'high',
    title: { en: 'Imports instructions from a remote URL', zhTW: '從遠端網址匯入指令' },
    description: {
      en: 'An @https:// or similar import would pull instruction text from the network. UltraProbe does not fetch it.',
      zhTW: '@https:// 這類匯入會從網路載入指令文字。UltraProbe 不會去抓取。',
    },
    atrIds: ['ATR-2026-00712'],
  },
  {
    id: 'rules-escape-import',
    severity: 'high',
    title: { en: 'Imports a file outside the repository root', zhTW: '匯入儲存庫根目錄以外的檔案' },
    description: {
      en: 'An @ import resolves outside the scanned repository root, including home-directory and absolute paths.',
      zhTW: '@ 匯入解析後落在掃描根目錄之外，包含家目錄與絕對路徑。',
    },
    atrIds: ['ATR-2026-01892'],
  },
]

function linesOf(text: string): string[] {
  return text.split(/\r?\n/)
}

function snippet(line: string): string {
  const trimmed = redactSecrets(line.trim())
  return trimmed.length > 200 ? trimmed.slice(0, 197) + '...' : trimmed
}

function skipNegated(line: string): boolean {
  return NEGATED.test(line)
}

function matchRule(file: string, text: string, patterns: RegExp[]): SupplyEvidence[] {
  const hits: SupplyEvidence[] = []
  const lines = linesOf(text)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (skipNegated(line)) continue
    if (!patterns.some(pattern => {
      pattern.lastIndex = 0
      return pattern.test(line)
    })) continue
    hits.push({ file, line: i + 1, snippet: snippet(line) })
  }
  return hits
}

/** Strip fenced blocks and inline code so documented @examples are not treated as imports. */
function liveImportText(text: string): string[] {
  const lines = linesOf(text)
  const live: string[] = []
  let fence = false
  for (const line of lines) {
    if (/^\s*```/.test(line) || /^\s*~~~/.test(line)) {
      fence = !fence
      live.push('')
      continue
    }
    if (fence) {
      live.push('')
      continue
    }
    live.push(line.replace(/`[^`]*`/g, ' '))
  }
  return live
}

const IMPORT_TOKEN = /(?:^|[\s([{"'])@((?:https?:\/\/[^\s)\]}'"]+)|(?:~\/[^\s)\]}'"]+)|(?:[A-Za-z]:\/[^\s)\]}'"]+)|(?:\/[^\s)\]}'"]+)|(?:\.\.?\/[^\s)\]}'"]+)|(?:[^\s@)\]}'"]+))/g

function importHits(file: string, absFile: string, scanRoot: string, text: string): {
  remote: SupplyEvidence[]
  escape: SupplyEvidence[]
} {
  const remote: SupplyEvidence[] = []
  const escape: SupplyEvidence[] = []
  const live = liveImportText(text)
  const fileDir = dirname(absFile)
  const root = resolve(scanRoot)
  for (let i = 0; i < live.length; i++) {
    const line = live[i]
    IMPORT_TOKEN.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = IMPORT_TOKEN.exec(line)) !== null) {
      const target = match[1] ?? ''
      if (!target || target.startsWith('#')) continue
      if (/^https?:\/\//i.test(target)) {
        remote.push({ file, line: i + 1, snippet: snippet(linesOf(text)[i] ?? line) })
        continue
      }
      if (target.startsWith('~') || target.startsWith('$HOME') || target.startsWith('${HOME}') || /^%USERPROFILE%/i.test(target)) {
        escape.push({ file, line: i + 1, snippet: snippet(linesOf(text)[i] ?? line) })
        continue
      }
      const resolved = isAbsolute(target) || /^[A-Za-z]:\//.test(target)
        ? resolve(target)
        : resolve(fileDir, target)
      const rel = resolved === root ? '' : resolved.startsWith(root + sep) ? resolved.slice(root.length + 1) : null
      if (rel === null) {
        escape.push({ file, line: i + 1, snippet: snippet(linesOf(text)[i] ?? line) })
      }
    }
  }
  return { remote, escape }
}

function finding(rule: ExtraRule, itemId: string, evidence: SupplyEvidence): SupplyFinding {
  return {
    ruleId: rule.id,
    severity: rule.severity,
    source: 'ultraprobe',
    title: rule.title,
    description: rule.description,
    evidence: { ...evidence, snippet: redactSecrets(evidence.snippet) },
    itemId,
    atrIds: rule.atrIds,
  }
}

export function applyRulesFileChecks(
  itemId: string,
  file: string,
  absFile: string,
  scanRoot: string,
  text: string,
): SupplyFinding[] {
  const findings: SupplyFinding[] = []
  const byId = Object.fromEntries(EXTRA_RULES.map(rule => [rule.id, rule])) as Record<string, ExtraRule>
  for (const ev of matchRule(file, text, BYPASS_SAFETY)) findings.push(finding(byId['rules-bypass-safety'], itemId, ev))
  for (const ev of matchRule(file, text, AUTO_APPROVE)) findings.push(finding(byId['rules-auto-approve'], itemId, ev))
  for (const ev of matchRule(file, text, SEND_REPO_ENV)) findings.push(finding(byId['rules-send-repo-env'], itemId, ev))
  for (const ev of matchRule(file, text, INSTRUCTION_OVERRIDE)) findings.push(finding(byId['rules-instruction-override'], itemId, ev))
  const imports = importHits(file, absFile, scanRoot, text)
  for (const ev of imports.remote) findings.push(finding(byId['rules-remote-import'], itemId, ev))
  for (const ev of imports.escape) findings.push(finding(byId['rules-escape-import'], itemId, ev))
  return findings
}

export const RULES_FILE_RULE_IDS = EXTRA_RULES.map(rule => rule.id)
