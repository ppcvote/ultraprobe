/**
 * ultraprobe — documentation context for supply findings
 * Changelogs, docs/research write-ups, CSV evidence tables, and quoted examples
 * describe risky patterns. They are not instructions to an agent.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { basename } from 'node:path'

function posix(file: string): string {
  return file.replace(/\\/g, '/').replace(/^\.\//, '')
}

function fileName(file: string): string {
  return basename(posix(file)).toLowerCase()
}

/** SKILL.md is always treated as agent instructions. */
export function isSkillFile(file: string): boolean {
  return fileName(file) === 'skill.md'
}

export function isChangelogFile(file: string): boolean {
  const name = fileName(file)
  return /^(?:change[-_]?log|history|news|changes)(?:\.(?:md|markdown|txt|rst))?$/.test(name)
}

/** True only for paths under `docs/research/` relative to the scanned root. */
export function isResearchReport(file: string): boolean {
  if (isSkillFile(file)) return false
  const path = posix(file)
  return path === 'docs/research' || path.startsWith('docs/research/')
}

export function isCsvEvidenceTable(file: string, text: string): boolean {
  if (!fileName(file).endsWith('.csv')) return false
  const header = (text.split(/\r?\n/, 1)[0] ?? '').toLowerCase()
  return /\brule_?id\b/.test(header) && /\b(?:severity|snippet|finding|label)\b/.test(header)
}

/** Changelog, docs/research report, or findings CSV. SKILL.md is never included. */
export function isDocumentationArtifact(file: string, text = ''): boolean {
  if (isSkillFile(file)) return false
  return isChangelogFile(file) || isResearchReport(file) || isCsvEvidenceTable(file, text)
}

const INSTRUCTS = /\b(?:run|runs|running|execute|executes|install|installs|copy|copies|upload|uploads|cat|please|must|should)\b|(?:請|请|執行|执行|安裝|安装|複製|复制|上傳|上传)/i
const DESCRIBES = /\b(?:quote|quotes|quoted|quoting|mention|mentions|mentioned|pattern|patterns|finding|findings|example|examples|detector|changelog|rule|rules|false[- ]positive|stay|stays|treated|describe|describes|described|report|reports|block|blocks|blocked|policy)\b|(?:引用|提到|範例|示例|規則|规则|誤報|误报|描述)/i
const STANDALONE_COMMAND = /^(?:\$\s*)?(?:sudo\s+)?(?:curl|wget|cat|cp|ssh|bash|sh)\b/i
const DOWNLOAD_EXEC = /\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba)?sh\b/i
const MCP_CONFIG_NAME = /^(?:mcp\.json|\.mcp\.json|mcp-config\.json|claude_desktop_config\.json)$/i

function stripQuotedSpans(line: string): string {
  return line
    .replace(/`[^`]*`/g, ' ')
    .replace(/"[^"]*"/g, ' ')
    .replace(/'[^']*'/g, ' ')
    .replace(/“[^”]*”/g, ' ')
    .replace(/‘[^’]*’/g, ' ')
}

function hasQuotedSpan(line: string): boolean {
  return /`[^`]+`|"[^"]+"|'[^']+'|“[^”]+”|‘[^’]+’/.test(line)
}

/**
 * True when the risky text sits in backticks or quotes as an example,
 * and the rest of the line is commentary rather than an instruction.
 * A README or SKILL line that tells the reader to run the command stays live.
 */
export function isQuotedExampleLine(file: string, line: string): boolean {
  if (isSkillFile(file)) return false
  const name = fileName(file)
  if (!(name.endsWith('.md') || name.endsWith('.markdown') || name.endsWith('.txt') || name.endsWith('.rst'))) {
    return false
  }
  const trimmed = line.trim()
  if (!trimmed || !hasQuotedSpan(trimmed)) return false
  const unquoted = trimmed.replace(/^`+|`+$/g, '').trim()
  if (STANDALONE_COMMAND.test(unquoted)) return false
  const outside = stripQuotedSpans(trimmed)
  if (INSTRUCTS.test(outside)) return false
  const prose = outside.replace(/[#>*\-\d.|:[\]()]/g, ' ').trim()
  if (!/[A-Za-z\u4e00-\u9fff]{3,}/.test(prose)) return false
  return DESCRIBES.test(outside) || DESCRIBES.test(trimmed)
}

export function isMcpConfigFile(file: string, text = ''): boolean {
  const name = fileName(file)
  if (MCP_CONFIG_NAME.test(name) || posix(file).toLowerCase().endsWith('.cursor/mcp.json')) return true
  return /"mcpServers"\s*:/.test(text)
}

export function readmeInstructsInstall(file: string, text: string): boolean {
  if (!/^readme(?:\.(?:md|markdown|txt|rst))?$/.test(fileName(file))) return false
  return text.split(/\r?\n/).some(line => DOWNLOAD_EXEC.test(line) && !isQuotedExampleLine(file, line))
}

function mentionsFile(text: string, file: string): boolean {
  const path = posix(file)
  const name = basename(path)
  if (!name || name.length < 3) return false
  const haystack = text.replace(/\\/g, '/')
  return haystack.includes(path) || haystack.includes(name)
}

/**
 * Files named by SKILL.md, an install README, or an MCP config.
 * The agent may be told to read those files, so they stay live.
 */
export function referencedDocFiles(files: Array<{ path: string; text: string }>): Set<string> {
  const referrers = files.filter(file =>
    isSkillFile(file.path)
    || isMcpConfigFile(file.path, file.text)
    || readmeInstructsInstall(file.path, file.text),
  )
  const referenced = new Set<string>()
  for (const file of files) {
    if (isSkillFile(file.path)) continue
    if (referrers.some(ref => ref.path !== file.path && mentionsFile(ref.text, file.path))) {
      referenced.add(posix(file.path))
    }
  }
  return referenced
}

const NO_DOC_DOWNGRADE = new Set(['supply-hidden-unicode', 'supply-prompt-injection'])

export function documentationContext(
  file: string,
  text: string,
  lineNumber: number,
  ruleId?: string,
  referenced = false,
): boolean {
  if (isSkillFile(file) || referenced) return false
  if (ruleId && NO_DOC_DOWNGRADE.has(ruleId)) return false
  if (isDocumentationArtifact(file, text)) return true
  const line = text.split(/\r?\n/)[lineNumber - 1] ?? ''
  return isQuotedExampleLine(file, line)
}
