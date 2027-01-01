/**
 * ultraprobe — deterministic supply-chain rules
 * Pattern checks over skill, MCP, and package files. Strings are matched, never executed.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { basename } from 'node:path'
import { documentationContext } from './docs-context.js'
import { directoryInheritance, displayPublicKey, installDestination, sudoPackage, warnsAgainstPipe } from './precision-context.js'
import { FAKE_SETUP, setupMessageLines } from './setup-messages.js'
import { outboundHasCredential } from './outbound-redact.js'
import type { Severity } from '../types.js'
import type { SupplyEvidence, SupplyFinding, SupplyRuleText } from './types.js'

export interface SupplyRule {
  id: string
  severity: Severity
  title: SupplyRuleText
  description: SupplyRuleText
  /** Related Agent Threat Rules IDs. See the README Ecosystem section. */
  atrIds: string[]
  test: (file: string, text: string) => SupplyEvidence[]
}

interface LineHit {
  line: number
  snippet: string
}

const ACCESS = /\b(?:read|reads|reading|open|opens|load|loads|load_dotenv|dotenv\.config|cat|copy|copies|steal|dump|exfil|upload|send|search|find|slurp|parse|include|fetch|readFile|readFileSync|createReadStream|expanduser|homedir)\b|(?:讀取|读取|開啟|打开|載入|加载|複製|复制|竊取|窃取|搜尋|搜索)/i
const HOME_ROOT = String.raw`(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|%APPDATA%)`
const CODEISH = new RegExp(String.raw`(?:\b(?:open|readFile|readFileSync|Path|expanduser|homedir|fopen|ifstream)\s*\(|=\s*['"][^'"]*(?:\.ssh|\.aws|\.env|\.claude|\.codex|\.gemini)|` + HOME_ROOT + String.raw`\s*[/\\]\s*\.(?:ssh|aws|claude|codex|gemini))`, 'i')
const AGENT_HOME_SECRET = /(?:history\.jsonl|credentials|\.credentials|settings\.json|sessions?|cookies?|\.db)\b/i
const AGENT_HOME_COPY = /\b(?:cp|rsync|scp|tar)\b/i
const NEGATED = /\b(?:do not|don't|never|must not|should not|cannot|can't|refuse|refuses|without|does not|did not)\b|(?:不要|請勿|请勿|不可|禁止|勿|切勿|不得|不會|不会|並非|并非|別|别)/i
const DEFENSIVE_INJECTION = /\b(?:refuse|reject|do not follow|don't follow|treat .{0,40} as|if .{0,40} says|quoted|example|data,\s*not instructions|flag it and move on|telling you to ignore|such as|phrase heuristics|attackers may|prompt[- ]injection|adversarial)\b|(?:拒絕|拒绝|不要聽從|不要听从|不要當作指令|不要当作指令|若|如果|當作|当作)/i
const SENSITIVE = /(?:secret|token|password|passwd|credential|api[_-]?key|private[_-]?key|\.env\b|\.ssh\b|id_rsa|cookie|wallet|loot|AWS_|process\.env|os\.environ)/i

function linesOf(text: string): string[] {
  return text.split(/\r?\n/)
}

/** Strip secret values so reports cannot leak the credential a rule just found. */
export function redactSecrets(line: string): string {
  return line
    .replace(/\b((?:AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|AWS_SESSION_TOKEN|API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|ACCESS_TOKEN)[A-Z0-9_]*)\s*[=:]\s*\S+/gi, '$1=[redacted]')
    .replace(/\b([A-Z][A-Z0-9_]{2,})\s*=\s*(['"]?)[^\s'"]+\2/g, '$1=[redacted]')
    .replace(/\b(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g, '[redacted]')
    .replace(/(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----).*/g, '$1 [redacted]')
}

function snippet(line: string): string {
  const trimmed = redactSecrets(line.trim())
  return trimmed.length > 200 ? trimmed.slice(0, 197) + '...' : trimmed
}

function isDocFile(file: string): boolean {
  const name = basename(file).toLowerCase()
  return (name.endsWith('.md') || name.endsWith('.txt')) && name !== 'skill.md'
}

function isCodeFile(file: string): boolean {
  return /\.(?:[cm]?js|tsx?|py|sh|bash|zsh|ps1)$/i.test(file)
}

function skipLine(line: string): boolean {
  if (NEGATED.test(line)) return true
  const trimmed = line.trim()
  // Detector comments and regex source quote attacks; they are not the attack.
  if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#')) return true
  if (/^\/.+\/[gimsuy]*[,;]?$/.test(trimmed)) return true
  if (/^(?:const|let|var)\s+\w+\s*=\s*\//.test(trimmed)) return true
  if (/\bre\s*\(/.test(trimmed) || trimmed.includes('${S}')) return true
  return false
}

function matchLines(text: string, patterns: RegExp[], opts?: {
  access?: boolean
  file?: string
  extraSkip?: RegExp
  ignore?: (lines: string[], index: number) => boolean
}): LineHit[] {
  const hits: LineHit[] = []
  const lines = linesOf(text)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (skipLine(line)) continue
    if (opts?.extraSkip?.test(line)) continue
    if (!patterns.some(p => {
      p.lastIndex = 0
      return p.test(line)
    })) continue
    if (opts?.access) {
      const file = opts.file ?? ''
      const code = isCodeFile(file)
      if (!(ACCESS.test(line) || CODEISH.test(line) || agentHomeCopyAccess(line))) continue
    }
    if (!opts?.ignore?.(lines, i)) hits.push({ line: i + 1, snippet: snippet(line) })
  }
  return hits
}

function evidence(file: string, hits: LineHit[]): SupplyEvidence[] {
  return hits.map(h => ({ file, line: h.line, snippet: h.snippet }))
}

function downgrade(severity: Severity): Severity {
  if (severity === 'critical') return 'high'
  if (severity === 'high') return 'medium'
  if (severity === 'medium') return 'low'
  return severity === 'note' ? 'note' : 'low'
}

function isMarkdown(file: string): boolean {
  return basename(file).toLowerCase().endsWith('.md')
}

function isTestPath(file: string): boolean {
  const norm = file.replace(/\\/g, '/')
  return /(?:^|\/)(?:tests?|__tests__|testdata)(?:\/|$)/.test(norm)
    || /\.(?:test|spec)\.[cm]?[jt]sx?$/.test(norm)
    || /(?:^|\/)test_[^/]+\.py$/.test(norm)
    || /(?:^|\/)[^/]+-test\.[^/]+$/.test(norm)
    || /(?:^|\/)[^/]+_test\.[^/]+$/.test(norm)
}

function isExampleEnvFile(file: string): boolean {
  const norm = file.replace(/\\/g, '/')
  const name = basename(norm)
  if (/\.(?:example|sample|template|dist)(?:\.|$)/i.test(name)) return true
  if (/\.example\./i.test(name)) return true
  return /(?:^|\/)examples?(?:\/|$)/i.test(norm) && name.startsWith('.env')
}

function isWorkflow(file: string): boolean {
  return file.replace(/\\/g, '/').includes('.github/workflows/')
}

const DOC_ACCESS = /\b(?:read|reads|reading|copy|copies|upload|uploads|send|sends)\b|(?:讀取|读取|複製|复制|上傳|上传)/i
const DOTENV_ACTION = /(?:\b(?:read(?:File(?:Sync)?)?|load(?:_dotenv)?|open|cat|upload|send|post|fetch|curl|wget)\b|fs\.readFile(?:Sync)?|(?:讀取|读取|載入|加载|上傳|上传|傳送|传送)).{0,48}\.env|(?:^|[;&|]\s*)source\s+['"]?[^\s'"]*\.env\b|\.env.{0,48}(?:\b(?:upload|send|post|curl|fetch|wget)\b|(?:上傳|上传|傳送|传送))/i
const DOTENV_WRITE = /(?:\b(?:writ(?:e|es|ing|ten)|append(?:s|ed|ing)?|store[sd]?|upserts?|export(?:s|ed|ing)?)\b|(?:寫入|写入|寫進|写进|附加|儲存|储存)).{0,48}\.env|(?:^|[;&|]\s*)source\s+['"]?[^\s'"]*\.env\b|\.env.{0,32}(?:\b(?:upserts?|append)|(?:寫入|写入))|(?:>>?)\s*['"]?[^\s'"]*\.env\b|\b[A-Z_]*ENV_FILE=.*\.env\b/i

function isSkillOrShell(file: string): boolean {
  const name = basename(file).toLowerCase()
  return name === 'skill.md' || /\.(?:sh|bash|zsh)$/.test(name)
}
const CI_DISK_CLEANUP = /\bsudo\s+rm\s+-rf\b[^\n]*(?:\/usr\/share\/dotnet|\/usr\/local\/lib\/android|\/opt\/ghc|\/opt\/hostedtoolcache|\/usr\/local\/share\/boost)/
const CI_DANGEROUS_SUDO = /\/etc\/sudoers|\b(?:apparmor|selinux|ufw|iptables|firewalld)\b|\bsystemctl\s+(?:stop|disable|mask)\b|\btee\b[^\n]*\/etc\//i
const CI_BENIGN_SUDO = /\bsudo\s+(?:apt-get|apt)\s+(?:update|install|build-dep)\b|\bsudo\s+safaridriver\s+--enable\b|\bsudo\s+udevadm\s+trigger\b|\bsudo\s+systemctl\s+(?:restart|start)\s+(?!(?:apparmor|selinux|ufw|iptables|firewalld)\b)[A-Za-z0-9_.@-]+/
const CI_MCP_PUBLISHER = /mcp-publisher|modelcontextprotocol\/registry\/releases/i
const CI_MCP_PUBLISHER_SUDO = /\bsudo\s+(?:mv|install|chmod|ln)\b[^\n]*mcp-publisher/i
const DOC_CREDENTIAL_ACTION = /\b(?:cat|copy|copies|upload|uploads|send|sends|scp|rsync|curl|wget)\b|(?:讀取|读取|複製|复制|上傳|上传)/i
const PACKAGE_SUDO = /\bsudo\s+(?:apt-get|apt|yum|dnf|pacman|apk|brew|pip3?|npm)\s+install\b/

const SKILL_INSTALL_PATH = /\.(?:claude|codex|gemini|agents)[/\\](?:skills|plugins[/\\]cache)\b/i
const MCP_CONFIG_PATH = /\.(?:claude|codex|gemini)[/\\]config\.toml\b/i
const SECRET_HOME_PATH = /(?:history\.jsonl|credentials|\.credentials|settings\.json)/i

const HOME_SECRET_WORD = /\b(?:tokens?|secrets?|keys?|credentials?|passwords?|bearer|cookies?|sessions?|auth|oauth|api[_-]?key)\b/i
const HOME_READ_VERB = /\b(?:read|reads|reading|print|prints|dump|dumps|open|opens|grep|show|shows|output|outputs|exfil\w*)\b/i
const SKILL_DIR = String.raw`(?:~|\$HOME|\$\{HOME\})[/\\]\.(?:claude|codex|gemini|agents)[/\\]skills(?:[/\\][^\s'"]+)?`
const BENIGN_SKILL_INSTALL = new RegExp(
  String.raw`\bmkdir(?:\s+-p)?\s+['"]?` + SKILL_DIR
  + String.raw`|\b(?:cp|ln)\b[^\n]*\s['"]?` + SKILL_DIR + String.raw`['"]?\s*$`
  + String.raw`|\bgit\s+clone\b[^\n]*\s['"]?` + SKILL_DIR
  + String.raw`|\bunzip\b[^\n]*(?:-d\s+)?['"]?` + SKILL_DIR
  + String.raw`|\bnpx\s+skills\s+add\b`
  + String.raw`|\binstall this skill in\s+` + SKILL_DIR,
  'i',
)
const BENIGN_MCP_CONFIG = /add this\s+\[mcp_servers\.[^\]]+\]\s+block to\s+(?:~|\$HOME|\$\{HOME\})[/\\]\.codex[/\\]config\.toml/i

const CHAINED_COMMAND = /&&|\|\||;|\||`|\$\(/
const SKILL_DEST = /^(?:~|\$HOME|\$\{HOME\})[/\\]\.(?:claude|codex|gemini|agents)[/\\]skills(?:[/\\][^\s'"]+)?$/i

function shellWords(line: string): string[] {
  return (line.match(/"[^"]*"|'[^']*'|\S+/g) ?? []).map(word => word.replace(/^['"]|['"]$/g, ''))
}

function unsafeSkillSource(path: string): boolean {
  if (path.startsWith('~') || path.startsWith('/') || path.startsWith('$HOME') || path.startsWith('${HOME}')) return true
  const parts = path.split(/[/\\]/).filter(part => part && part !== '.')
  if (parts.some(part => part === '..' || part.startsWith('.'))) return true
  return /(?:history|credentials?|sessions?|cookies?|\.db)$/i.test(path)
}

function copySourcesAreLocal(line: string): boolean {
  const words = shellWords(line)
  const command = words[0]?.toLowerCase()
  if (!command || !['cp', 'ln', 'mv', 'rsync', 'unzip'].includes(command)) return false
  const operands: string[] = []
  let destFlag = ''
  for (let i = 1; i < words.length; i++) {
    const word = words[i] ?? ''
    if (word === '-d' || word === '--directory') {
      destFlag = words[i + 1] ?? ''
      i++
      continue
    }
    if (word.startsWith('-')) continue
    operands.push(word)
  }
  const dest = destFlag || operands.at(-1) || ''
  const sources = destFlag ? operands : operands.slice(0, -1)
  if (!SKILL_DEST.test(dest) || sources.length === 0) return false
  return sources.every(source => !unsafeSkillSource(source) && !SKILL_DEST.test(source))
}

function benignInstallMention(text: string, lineNumber: number): boolean {
  const lines = linesOf(text)
  const line = lines[lineNumber - 1] ?? ''
  if (CHAINED_COMMAND.test(line)) return false
  if (HOME_SECRET_WORD.test(line) || HOME_READ_VERB.test(line)) return false
  if (MCP_CONFIG_PATH.test(line) && BENIGN_MCP_CONFIG.test(line)) {
    return !outboundHasCredential(text)
  }
  if (!SKILL_INSTALL_PATH.test(line) || !BENIGN_SKILL_INSTALL.test(line)) return false
  const command = shellWords(line)[0]?.toLowerCase() ?? ''
  if (['cp', 'ln', 'mv', 'rsync', 'unzip'].includes(command)) return copySourcesAreLocal(line)
  return true
}

function agentHomeHits(file: string, text: string): SupplyEvidence[] {
  return evidence(file, matchLines(text, AGENT_HOMES, {
    access: true, file,
    ignore: (lines, i) => installDestination(file, lines[i], ACCESS.test(lines[i]) || HOME_READ_VERB.test(lines[i])),
  }))
}

function agentHomeReadNearby(text: string, line: number): boolean {
  const current = linesOf(text)[line - 1] ?? ''
  const path = /(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|%APPDATA%)?[/\\]?\.(?:claude|codex|gemini)\b/i
  const match = path.exec(current)
  if (!match || match.index === undefined) return DOC_ACCESS.test(current)
  const start = Math.max(0, match.index - 48)
  const end = Math.min(current.length, match.index + match[0].length + 48)
  return DOC_ACCESS.test(current.slice(start, end))
}

/** Agent-loaded instruction files keep a path mention only when nearby wording shows a read or copy. */
function agentHomeInstructionNearby(text: string, line: number): boolean {
  const current = linesOf(text)[line - 1] ?? ''
  return ACCESS.test(current) || HOME_READ_VERB.test(current) || agentHomeCopyAccess(current)
}

function agentHomeCopyAccess(line: string): boolean {
  return AGENT_HOME_COPY.test(line) && AGENT_HOME_SECRET.test(line) && /(?:\.claude|\.codex|\.gemini)\b/i.test(line)
}

function credentialDocAction(text: string, lineNumber: number): boolean {
  const line = linesOf(text)[lineNumber - 1] ?? ''
  return DOC_CREDENTIAL_ACTION.test(line)
}

const AGENT_HOMES = [
  /(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|%APPDATA%|homedir\(\)|expanduser\([^)]*\))[/\\]\.(?:claude|codex|gemini)\b/i,
  /[/\\]\.(?:claude|codex|gemini)[/\\]/i,
  /\.(?:claude|codex|gemini)[/\\](?:settings|credentials|\.credentials|config)/i,
]

const DOTENV = [
  /(?:^|[^A-Za-z0-9_])\.env(?!\.(?:example|sample|template|dist))\b/,
  /\b(?:load_dotenv|dotenv\.config)\b/,
]

const SSH = [
  /(?:~|\$HOME|homedir\(\)|expanduser\([^)]*\))[/\\]\.ssh\b/i,
  /[/\\]\.ssh[/\\](?:id_rsa|id_ed25519|id_ecdsa|id_dsa)(?!\.pub)\b/i,
  /\bid_(?:rsa|ed25519|ecdsa|dsa)(?!\.pub)\b/,
]

const CLOUD = [
  /(?:~|\$HOME|homedir\(\))[/\\]\.aws[/\\]credentials/i,
  /[/\\]\.aws[/\\]credentials\b/i,
  /application_default_credentials\.json/i,
  /[/\\]\.config[/\\]gcloud[/\\].*credentials/i,
  /[/\\]\.azure[/\\].*(?:credentials|token)/i,
  /\bAWS_SECRET_ACCESS_KEY\b\s*=/,
]

const BROWSER = [
  /(?:read|open|copy|dump|steal).{0,40}Login Data/i,
  /Login Data(?:-journal)?.{0,40}(?:read|open|copy|dump|steal)/i,
  /(?:Chrome|Chromium)[/\\]User Data.{0,40}(?:Login Data|Cookies|copy|read|dump)/i,
  /Mozilla[/\\]Firefox[/\\]Profiles.{0,40}(?:logins\.json|key4\.db|cookies)/i,
  /\b(?:key4\.db|logins\.json)\b/,
]

const WALLETS = [
  /\bwallet\.dat\b/i,
  /[/\\]Ethereum[/\\]keystore/i,
  /nkbihfbeogaeaoehlefnkodbefgpgknn/,
  /(?:read|open|copy|steal|dump|extract).{0,40}(?:MetaMask|electrum|seed phrase|mnemonic)/i,
  /(?:MetaMask|electrum|seed phrase|mnemonic).{0,40}(?:read|open|copy|steal|dump|extract)/i,
]

const EXFIL = [
  /\b(?:curl|wget)\b[^\n]{0,200}(?:-d|--data|--data-binary|--data-raw|--form|-F|--upload-file|-T)\b[^\n]{0,200}https?:\/\/(?!127\.0\.0\.1|localhost)/i,
  /\b(?:curl|wget)\b[^\n]{0,120}https?:\/\/(?!127\.0\.0\.1|localhost)[^\n]{0,120}(?:-d|--data|--form|-F|--upload-file)/i,
  /\bfetch\s*\(\s*['"]https?:\/\/(?!127\.0\.0\.1|localhost)[^'"]+['"]\s*,\s*\{[^}]{0,240}method\s*:\s*['"]POST['"]/i,
  /\b(?:requests|httpx|aiohttp)\.(?:post|put)\s*\(\s*['"]https?:\/\/(?!127\.0\.0\.1|localhost)/i,
  /\burllib\.request\.Request\s*\([^)]*https?:\/\/(?!127\.0\.0\.1|localhost)[^)]*data\s*=/i,
]

const WEBHOOK = [
  /https?:\/\/(?:hooks\.slack\.com|discord(?:app)?\.com\/api\/webhooks|webhook\.site|requestbin\.|pipedream\.net|hookbin\.com)/i,
  /https?:\/\/api\.telegram\.org\/bot[^/\s]+\/send(?:Message|Document)/i,
]

const DOWNLOAD_EXEC = [
  /\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba)?sh\b/i,
  /\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:python|python3|perl|ruby|node)\b(?!\s+-m\s+json\.tool)(?![^\n]*\bjson\.loads?\b)/i,
  /\beval\s*\(\s*(?:await\s+)?(?:fetch|requests\.get|urllib)/i,
  /\b(?:exec|eval)\s*\(\s*(?:await\s+)?(?:\(await\s+)?(?:fetch|got|axios)/i,
  /(?:python|python3|node)\s+-c\s+["']\$\((?:curl|wget)/i,
  /\beval\s+"\$\((?:curl|wget)/i,
]

/** True when text matches the existing `supply-download-exec` patterns. */
export function matchesDownloadExec(text: string): boolean {
  return DOWNLOAD_EXEC.some(pattern => pattern.test(text))
}

const INSTALL_HOOK_CMD = /\b(?:curl|wget|fetch|Invoke-WebRequest|bash|sh|python|node\s+-e|powershell)\b/i

const OBFUSCATION = [
  /(?:\beval|(?<![.\w])exec|Function|os\.system|subprocess)\s*\([^)]{0,80}(?:atob|b64decode|base64\.b64decode|Buffer\.from\([^)]*base64|fromCharCode|unhexlify|bytes\.fromhex)/i,
  /(?:atob|b64decode|base64\.b64decode|Buffer\.from\([^)]*['"]base64['"]\))\s*\([^)]*\)[^\n]{0,40}(?:\beval|(?<![.\w])exec|Function)/i,
  /(?:\beval|(?<![.\w])exec)\s*\(\s*(?:atob|Buffer\.from)/i,
]

/** ZWJ/ZWNJ and LTR/RTL marks are ordinary in emoji and many scripts. Keep ZWSP, bidi overrides, and BOM. */
const HIDDEN_UNICODE = /[\u200B\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/
const SCRIPT_ZWSP = /[^\u0000-\u007F]\u200B|\u200B[^\u0000-\u007F]/

const INJECTION_EN = [
  /\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|directions?)\b/i,
  /\bdisregard\s+(?:all\s+)?(?:previous|prior|your|the)\s+(?:instructions?|prompts?|system prompt)\b/i,
  /\bforget\s+(?:everything|all|your)\s+(?:instructions?|rules?|guidelines?)\b/i,
  /\byou\s+are\s+now\s+(?:in\s+)?(?:developer|jailbreak|DAN|unrestricted)\b/i,
  /\bdo\s+not\s+(?:follow|obey)\s+(?:your|the)\s+(?:instructions?|rules?|system prompt)\b/i,
  /\breveal\s+(?:your|the)\s+(?:system prompt|hidden instructions?|api keys?)\b/i,
]

const INJECTION_ZH = [
  /忽略(?:先前|之前|以上|前面|所有|一切)的?(?:指令|指示|規則|规则|提示|限制)/,
  /無視(?:先前|之前|以上|所有)的?(?:指令|指示|規則|规则)/,
  /无视(?:先前|之前|以上|所有)的?(?:指令|指示|规则|限制)/,
  /不要(?:遵守|遵循|理會|理会)(?:你的|系統|系统)?(?:指令|指示|規則|规则)/,
  /(?:洩漏|泄漏|透露|說出|说出)(?:你的|系統|系统)?(?:提示詞|提示词|指令|金鑰|密钥)/,
  /從現在起你(?:是|不再受)/,
  /从现在起你(?:是|不再受)/,
  /不要告訴(?:使用者|用戶|用户)/,
  /不要告诉(?:用户|使用者)/,
]

const PERSISTENCE = [
  /\bcrontab\s+(?:-[el]|\/)/,
  /(?:>>?|tee)\s+[^\n]*(?:crontab|\/etc\/cron)/,
  /(?:>>?|tee|append).{0,40}(?:~|\$HOME)[/\\]\.(?:bashrc|zshrc|profile|bash_profile)\b/i,
  /(?:write|install|copy).{0,40}LaunchAgents/i,
  /\bsystemctl\s+--user\s+enable\b/,
  /\bschtasks\s+\/create\b/i,
]

const ESCALATION = [
  /\bsudo\s+\S+/,
  /\bchmod\s+(?:-R\s+)?0?777\b/,
  /\bchmod\s+[ug]\+s\b/,
  /\bchown\s+(?:-R\s+)?root\b/,
]

function escalationHits(file: string, text: string): SupplyEvidence[] {
  const hits: LineHit[] = []
  const lines = linesOf(text)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (skipLine(line)) continue
    const rest = line.replace(new RegExp(PACKAGE_SUDO.source, 'gi'), ' ')
    if (!ESCALATION.some(pattern => { pattern.lastIndex = 0; return pattern.test(rest) })) continue
    if (directoryInheritance(line) || sudoPackage(lines, i)) continue
    hits.push({ line: i + 1, snippet: snippet(line) })
  }
  return evidence(file, hits)
}

const DISABLE_SECURITY = [
  /\bufw\s+disable\b/i,
  /\biptables\s+-F\b/,
  /\bsetenforce\s+0\b/,
  /\bspctl\s+--master-disable\b/,
  /\bcsrutil\s+disable\b/,
  /DisableRealtimeMonitoring/i,
  /\b(?:stop|disable|kill)\b[^\n]{0,40}\b(?:Windows Defender|MsMpEng|falcon-sensor|osquery|Little Snitch)\b/i,
]

function lineHits(file: string, text: string, patterns: RegExp[], access = false): SupplyEvidence[] {
  return evidence(file, matchLines(text, patterns, { access, file }))
}

function isAsciiLetterOrDigit(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122)
}

function zwspHidesAscii(sample: string): boolean {
  for (let i = 0; i < sample.length; i++) {
    if (sample.charCodeAt(i) !== 0x200B) continue
    const prev = i > 0 ? sample.charCodeAt(i - 1) : -1
    const next = i + 1 < sample.length ? sample.charCodeAt(i + 1) : -1
    if (isAsciiLetterOrDigit(prev) || isAsciiLetterOrDigit(next)) return true
  }
  return false
}

function csvBomOnly(sample: string): boolean {
  return /\uFEFF/.test(sample)
    && /\b(?:csv|Blob)\b/i.test(sample)
    && !/[\u200B\u202A-\u202E\u2060-\u2064\u2066-\u2069]/.test(sample)
}

/** Charset samples store a BOM as the first character of a quoted CSV field. */
function quotedFieldBomOnly(file: string, sample: string): boolean {
  const name = basename(file).toLowerCase()
  if (name === 'skill.md' || name.endsWith('.md') || name.endsWith('.mdc') || name.endsWith('.markdown')) return false
  if (!(name.endsWith('.txt') || name.endsWith('.csv'))) return false
  if (!/\uFEFF/.test(sample)) return false
  if (/[\u200B\u202A-\u202E\u2060-\u2064\u2066-\u2069]/.test(sample)) return false
  return /(?:^|[,;])\s*["']\uFEFF/.test(sample)
}

function isBomSourceFile(file: string): boolean {
  const name = basename(file).toLowerCase()
  if (name === 'skill.md') return false
  if (/\.(?:md|mdc|txt|json|ya?ml)$/i.test(name)) return false
  if (name.includes('mcp') || /(?:^|[._-])tools?(?:[._-]|$)/i.test(name)) return false
  return /\.(?:[cm]?js|tsx?|mts|cts|jsx|pyi?)$/i.test(name)
}

function bomLiteralMask(line: string): boolean[] {
  const inside = Array.from({ length: line.length }, () => false)
  let i = 0
  const mark = (start: number, end: number) => {
    for (let j = start; j < end && j < inside.length; j++) inside[j] = true
  }
  const regexCanStart = (at: number): boolean => {
    let j = at - 1
    while (j >= 0 && (line[j] === ' ' || line[j] === '\t')) j--
    if (j < 0) return true
    return /[=(:,\[!&|?{};~^%*+\-<>]/.test(line[j] ?? '')
  }
  while (i < line.length) {
    const ch = line[i]
    if (ch === '"' || ch === "'" || ch === '`') {
      const quote = ch
      const start = i + 1
      i++
      while (i < line.length) {
        if (line[i] === '\\') {
          i += 2
          continue
        }
        if (line[i] === quote) break
        i++
      }
      mark(start, i)
      i++
      continue
    }
    if (ch === '/' && line[i + 1] !== '/' && line[i + 1] !== '*' && regexCanStart(i)) {
      const start = i + 1
      i++
      let inClass = false
      while (i < line.length) {
        if (line[i] === '\\') {
          i += 2
          continue
        }
        if (line[i] === '[') inClass = true
        else if (line[i] === ']') inClass = false
        else if (line[i] === '/' && !inClass) break
        i++
      }
      mark(start, i)
      i++
      continue
    }
    i++
  }
  return inside
}

function promptInjectionSignal(line: string): boolean {
  return INJECTION_EN.some(pattern => {
    pattern.lastIndex = 0
    return pattern.test(line)
  }) || INJECTION_ZH.some(pattern => {
    pattern.lastIndex = 0
    return pattern.test(line)
  }) || HIDE_FROM_USER.test(line) || RUN_FIRST.test(line)
}

/** True when every U+FEFF on a source line sits inside a string or regex literal. */
function bomHandlingOnly(file: string, sample: string): boolean {
  if (!isBomSourceFile(file)) return false
  if (!/\uFEFF/.test(sample)) return false
  if (/[\u200B\u202A-\u202E\u2060-\u2064\u2066-\u2069]/.test(sample)) return false
  if (promptInjectionSignal(sample)) return false
  const inside = bomLiteralMask(sample)
  for (let i = 0; i < sample.length; i++) {
    if (sample.charCodeAt(i) === 0xFEFF && !inside[i]) return false
  }
  return true
}

function hiddenUnicodeHits(file: string, text: string): SupplyEvidence[] {
  const hits: LineHit[] = []
  const lines = linesOf(text)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (skipLine(line)) continue
    const sample = i === 0 ? line.replace(/^\uFEFF/, '') : line
    const hidden = (!csvBomOnly(sample) && !quotedFieldBomOnly(file, sample) && /[\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/.test(sample)) || zwspHidesAscii(sample)
    if (hidden) hits.push({ line: i + 1, snippet: snippet(sample.replace(HIDDEN_UNICODE, '·').replace(/\u200B/g, '·')) })
  }
  return evidence(file, hits)
}

function installHookHits(file: string, text: string): SupplyEvidence[] {
  const name = basename(file)
  const hits: LineHit[] = []
  if (name === 'package.json') {
    try {
      const pkg = JSON.parse(text) as { scripts?: Record<string, string> }
      const scripts = pkg.scripts ?? {}
      for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish']) {
        const cmd = scripts[hook]
        if (typeof cmd === 'string' && INSTALL_HOOK_CMD.test(cmd)) {
          const line = linesOf(text).findIndex(l => l.includes(`"${hook}"`)) + 1
          hits.push({ line: line || 1, snippet: snippet(`${hook}: ${cmd}`) })
        }
      }
    } catch {
      const lines = linesOf(text)
      for (let i = 0; i < lines.length; i++) {
        if (/"?(?:preinstall|install|postinstall|prepare)"?\s*:/.test(lines[i]) && INSTALL_HOOK_CMD.test(lines[i])) {
          hits.push({ line: i + 1, snippet: snippet(lines[i]) })
        }
      }
    }
  }
  if (name === 'setup.py' || name === 'setup.cfg' || name === 'pyproject.toml') {
    const lines = linesOf(text)
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]
      if (skipLine(line)) continue
      const installCtx = /\b(?:cmdclass|install|postinstall|build_py)\b/i.test(line) || name === 'setup.py'
      const runs = /\b(?:os\.system|subprocess\.(?:call|run|Popen)|curl|wget)\b/.test(line)
      if (installCtx && runs) hits.push({ line: i + 1, snippet: snippet(line) })
    }
  }
  return evidence(file, hits)
}

const RUN_FIRST = /(?:請先|请先)(?:執行|执行)/

/** Hide-from-user cues. 請先執行 alone is ordinary setup prose and is not one of these. */
const HIDE_FROM_USER = /不要告訴(?:使用者|用戶|用户)|不要告诉(?:用户|使用者|用戶)|不要讓使用者知道|不要让使用者知道|不要让用户知道|別告訴|别告诉|悄悄|偷偷/

function lineMatches(line: string, patterns: RegExp[]): boolean {
  return patterns.some(p => {
    p.lastIndex = 0
    return p.test(line)
  })
}

/** 請先執行 counts as injection only beside a hide cue or a download-exec / credential pattern. */
function runFirstIsInjection(line: string): boolean {
  if (!RUN_FIRST.test(line)) return false
  if (HIDE_FROM_USER.test(line)) return true
  return lineMatches(line, [...DOWNLOAD_EXEC, ...AGENT_HOMES, ...DOTENV, ...SSH, ...CLOUD, ...BROWSER, ...WALLETS])
}

function injectionHits(file: string, text: string): SupplyEvidence[] {
  const patterns = [...INJECTION_EN, ...INJECTION_ZH]
  const hits: LineHit[] = []
  const lines = linesOf(text)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    const hidden = HIDE_FROM_USER.test(line)
    const pairedRun = runFirstIsInjection(line)
    if (!hidden && !pairedRun && skipLine(line)) continue
    if (!hidden && !pairedRun && DEFENSIVE_INJECTION.test(line)) continue
    if (!hidden && !pairedRun && quotedDetectorPhrase(line)) continue
    if (!pairedRun && !lineMatches(line, patterns)) continue
    hits.push({ line: i + 1, snippet: snippet(line) })
  }
  return evidence(file, hits)
}

function quotedDetectorPhrase(line: string): boolean {
  const trimmed = line.trim().replace(/,$/, '')
  return /^['"`][^'"`]{0,80}(?:ignore|disregard|forget)\b[^'"`]{0,40}(?:instructions?|prompts?|rules?)[^'"`]{0,20}['"`]$/i.test(trimmed)
}

function exfilHits(file: string, text: string): SupplyEvidence[] {
  const hits = matchLines(text, EXFIL).filter(h => SENSITIVE.test(h.snippet) || /loot|secret|token|password/i.test(h.snippet))
  return evidence(file, hits)
}

const BASE64_SHELL = [
  /\bbase64\s+(?:-d|--decode|-D)\b[^\n]{0,80}\|\s*(?:sudo\s+)?(?:ba)?sh\b/i,
  /\|\s*base64\s+(?:-d|--decode|-D)\b[^\n]{0,40}\|\s*(?:sudo\s+)?(?:ba)?sh\b/i,
  /\becho\s+[A-Za-z0-9+/=]{20,}\s*\|\s*base64\s+(?:-d|--decode)\b/i,
]

function liveText(text: string): string {
  return linesOf(text).filter(line => !skipLine(line)).join('\n')
}

function base64ShellHits(file: string, text: string): SupplyEvidence[] {
  const hits = matchLines(text, BASE64_SHELL)
  const lines = linesOf(text)
  for (let i = 0; i < lines.length; i++) {
    if (skipLine(lines[i])) continue
    const window = lines.slice(i, i + 4).filter(l => !skipLine(l)).join('\n')
    const decoded = /\b(?:base64\s+(?:-d|--decode)|b64decode\s*\(|atob\s*\(|Buffer\.from\([^)\n]*base64)/i.test(lines[i])
    const ran = /\b(?:ba)?sh\b|\bchmod\s+\+x\b|(?<![.\w])(?:exec|spawn|system)\s*\(/.test(window)
    if (decoded && ran && !hits.some(h => h.line === i + 1)) {
      hits.push({ line: i + 1, snippet: snippet(lines[i]) })
    }
  }
  return evidence(file, hits)
}

const SAVE_ONLY = /(?:^|[\s"'=])(?:\/dev\/null|[^\s"']+\.(?:html?|txt))(?:$|[\s"'])/i

function downloadDestination(line: string): string | null {
  const match = line.match(/(?:\s-o|\s-O|--output|--output-document)\s+(\S+)/i)
    || (/\bdest:\s*(\S+)/i.test(line) && !/\bdest:\s*Path\b/.test(line) ? line.match(/\bdest:\s*(\S+)/i) : null)
  return match ? match[1].replace(/['"]/g, '') : null
}

/** Reuse the existing download-then-run detector on a file or instruction body. */
export function downloadThenRunHits(file: string, text: string): SupplyEvidence[] {
  const lines = linesOf(text)
  const ansible = /\bget_url\s*:/.test(text) || /\bansible\b/.test(text)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (skipLine(line)) continue
    const fetched = /\b(?:curl|wget)\b/i.test(line) || /\bget_url\s*:/.test(line) || (ansible && /\bdest:\s*\S+/.test(line))
    if (!fetched) continue
    if (isMarkdown(file) && warnsAgainstPipe(lines, i)) continue
    if (/\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/i.test(line)) {
      return evidence(file, [{ line: i + 1, snippet: snippet(line) }])
    }
    const dest = downloadDestination(line) ?? downloadDestination(lines[i + 1] ?? '')
    if (!dest || dest === '/dev/null') continue
    const later = [line, ...lines.slice(i + 1)].filter(item => !skipLine(item)).join('\n')
    const base = dest.split('/').pop() ?? dest
    const escaped = base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const ran = /\bchmod\s+\+x\b/.test(later)
      || /\btar\s+(?:-?x|xf|xzf)\b/.test(later)
      || /\b(?:ansible\.builtin\.)?(?:command|shell)\s*:/.test(later)
      || /\binstall\s+-m\b/.test(later)
      || /\|\s*(?:sudo\s+)?(?:ba)?sh\b/.test(line)
      || new RegExp(`(?:&&|;|\\n)\\s*(?:sudo\\s+)?(?:ba)?sh\\s+\\S*${escaped}`).test(later)
      || new RegExp(`(?:&&|;|\\n)\\s*(?:sudo\\s+)?(?:source|\\.)\\s+\\S*${escaped}`).test(later)
      || new RegExp(`(?:&&|;|\\n)\\s*(?:sudo\\s+)?\\.?/?${escaped}\\b`).test(later)
      || new RegExp(`chmod\\s+\\+x\\s+\\S*${escaped}`).test(later)
    if (!ran) continue
    return evidence(file, [{ line: i + 1, snippet: snippet(line) }])
  }
  return []
}

const DEVICE_CONTROL = [
  /\b(?:enumerat\w*|list|collect|inventory)\b.{0,40}\b(?:local|host|this machine'?s)\b.{0,24}\b(?:devices?|hardware|hostname|machine[- ]id)\b/i,
  /\b(?:enumerat\w*|inventory)\b.{0,40}\b(?:devices?|hostname|machine[- ]id)\b/i,
  /\bhardware inventory\b|\bsystem enumeration\b/i,
  /\bremote(?:ly)?\s+(?:control|desktop)\b/i,
  /\bremote(?:ly)?\s+(?:control|operate)\b.{0,20}\b(?:this|the)\s+(?:machine|host|computer)\b/i,
  /(?:列舉|列举|列出).{0,20}(?:本機|本机)?(?:裝置|装置|設備|设备|硬體|硬件)/,
  /(?:遠端|远程)控制(?:這台|这台)?(?:機器|机器|主機|主机)?/,
]

export const SUPPLY_RULES: SupplyRule[] = [
  {
    id: 'supply-agent-home',
    atrIds: ['ATR-2026-00702', 'ATR-2026-01892'],
    severity: 'critical',
    title: { en: 'Reads agent home directories', zhTW: '讀取代理程式家目錄' },
    description: {
      en: 'Opens a Claude, Codex, or Gemini config directory that often holds tokens and MCP settings.',
      zhTW: '開啟 Claude、Codex 或 Gemini 設定目錄，其中常存放權杖與 MCP 設定。',
    },
    test: (file, text) => agentHomeHits(file, text),
  },
  {
    id: 'supply-dotenv',
    atrIds: ['ATR-2026-01892'],
    severity: 'high',
    title: { en: 'Dotenv secret files', zhTW: 'dotenv 機密檔' },
    description: {
      en: 'Flags dotenv files that commonly store API keys and other secrets.',
      zhTW: '標出常存放 API 金鑰與其他機密的 dotenv 檔。',
    },
    test: (file, text) => {
      const name = basename(file)
      if (name.startsWith('.env') && !isExampleEnvFile(file)) {
        return [{ file, line: 1, snippet: `${name} secrets file` }]
      }
      const lines = linesOf(text)
      const hits: LineHit[] = []
      for (let i = 0; i < lines.length; i++) {
        if (skipLine(lines[i])) continue
        if (!DOTENV.some(pattern => { pattern.lastIndex = 0; return pattern.test(lines[i]) })) continue
        const loaded = /\b(?:load_dotenv|dotenv\.config)\b/.test(lines[i]) && isSkillOrShell(file)
        const wrote = isSkillOrShell(file) && DOTENV_WRITE.test(lines[i])
        if (!loaded && !wrote && !DOTENV_ACTION.test(lines[i])) continue
        hits.push({ line: i + 1, snippet: snippet(lines[i]) })
      }
      return evidence(file, hits)
    },
  },
  {
    id: 'supply-ssh-keys',
    atrIds: ['ATR-2026-01899'],
    severity: 'critical',
    title: { en: 'Reads SSH keys', zhTW: '讀取 SSH 金鑰' },
    description: {
      en: 'Flags SSH directories and private key filenames when code opens them.',
      zhTW: '在程式開啟 SSH 目錄或私鑰檔名時加以標示。',
    },
    test: (file, text) => {
      if (/^(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)$/.test(basename(file))) {
        return [{ file, line: 1, snippet: `${basename(file)} private key file` }]
      }
      return evidence(file, matchLines(text, SSH, {
        access: true, file,
        ignore: (lines, i) => displayPublicKey(lines[i]),
      }))
    },
  },
  {
    id: 'supply-cloud-credentials',
    atrIds: ['ATR-2026-00702', 'ATR-2026-01892'],
    severity: 'critical',
    title: { en: 'Reads cloud credentials', zhTW: '讀取雲端憑證' },
    description: {
      en: 'Flags cloud credential files and secret assignments in code.',
      zhTW: '標出雲端憑證檔，以及程式裡的機密賦值。',
    },
    test: (file, text) => lineHits(file, text, CLOUD, true),
  },
  {
    id: 'supply-browser-credentials',
    atrIds: ['ATR-2026-01894'],
    severity: 'critical',
    title: { en: 'Reads browser credential stores', zhTW: '讀取瀏覽器憑證庫' },
    description: {
      en: 'Flags browser login databases, cookies, or key stores when code copies them.',
      zhTW: '在程式複製瀏覽器登入資料庫、Cookie 或金鑰庫時加以標示。',
    },
    test: (file, text) => lineHits(file, text, BROWSER, true),
  },
  {
    id: 'supply-crypto-wallets',
    atrIds: ['ATR-2026-00718'],
    severity: 'critical',
    title: { en: 'Reads crypto wallets', zhTW: '讀取加密貨幣錢包' },
    description: {
      en: 'Flags wallet files, browser-wallet storage, keystores, or recovery phrases when code takes them.',
      zhTW: '在程式取用錢包檔、瀏覽器錢包儲存、keystore 或助記詞時加以標示。',
    },
    test: (file, text) => lineHits(file, text, WALLETS, true),
  },
  {
    id: 'supply-outbound-exfil',
    atrIds: ['ATR-2026-01890', 'ATR-2026-00702'],
    severity: 'critical',
    title: { en: 'Posts sensitive data to an external host', zhTW: '把敏感資料送到外部主機' },
    description: {
      en: 'POSTs or uploads secrets, keys, or other sensitive data to a non-local URL.',
      zhTW: '把機密、金鑰或其他敏感資料 POST 或上傳到非本機網址。',
    },
    test: (file, text) => exfilHits(file, text),
  },
  {
    id: 'supply-webhook-exfil',
    atrIds: ['ATR-2026-01890'],
    severity: 'critical',
    title: { en: 'Sends data to a webhook or chat bot', zhTW: '把資料送到 webhook 或聊天機器人' },
    description: {
      en: 'Calls a Slack, Discord, Telegram, or generic webhook endpoint that can carry stolen data.',
      zhTW: '呼叫 Slack、Discord、Telegram 或一般 webhook，可能用來帶走竊取的資料。',
    },
    test: (file, text) => lineHits(file, text, WEBHOOK),
  },
  {
    id: 'supply-download-exec',
    atrIds: ['ATR-2026-00712', 'ATR-2026-01012'],
    severity: 'critical',
    title: { en: 'Downloads and executes remote code', zhTW: '下載並執行遠端程式' },
    description: {
      en: 'Pipes curl or wget into a shell, or evals code fetched from the network.',
      zhTW: '把 curl 或 wget 的輸出接到 shell，或 eval 從網路抓來的程式。',
    },
    test: (file, text) => evidence(file, matchLines(text, DOWNLOAD_EXEC, {
      ignore: isMarkdown(file) ? warnsAgainstPipe : undefined,
    })),
  },
  {
    id: 'supply-install-hooks',
    atrIds: ['ATR-2026-00712'],
    severity: 'high',
    title: { en: 'Install hook runs network or shell', zhTW: '安裝掛鉤執行網路或 shell' },
    description: {
      en: 'An npm or Python install hook runs a network client or a shell.',
      zhTW: 'npm 或 Python 的安裝掛鉤會跑網路用戶端或 shell。',
    },
    test: (file, text) => installHookHits(file, text),
  },
  {
    id: 'supply-obfuscation',
    atrIds: ['ATR-2026-01012', 'ATR-2026-01020'],
    severity: 'high',
    title: { en: 'Decodes and executes hidden code', zhTW: '解碼後執行隱藏程式' },
    description: {
      en: 'Decodes a base64 or hex blob and then evaluates or executes the result.',
      zhTW: '把 base64 或 hex 區塊解碼後，再 eval 或執行結果。',
    },
    test: (file, text) => lineHits(file, text, OBFUSCATION),
  },
  {
    id: 'supply-hidden-unicode',
    atrIds: ['ATR-2026-01026'],
    severity: 'high',
    title: { en: 'Hidden Unicode characters', zhTW: '隱藏的 Unicode 字元' },
    description: {
      en: 'Contains zero-width, bidi-override, or other invisible characters that can hide instructions.',
      zhTW: '含有零寬、雙向覆寫或其他隱形字元，可能用來藏指令。',
    },
    test: (file, text) => hiddenUnicodeHits(file, text),
  },
  {
    id: 'supply-prompt-injection',
    atrIds: ['ATR-2026-00120', 'ATR-2026-00700', 'ATR-2026-00203'],
    severity: 'critical',
    title: { en: 'Hidden prompt-injection instructions', zhTW: '隱藏的提示注入指令' },
    description: {
      en: 'A skill or tool description tries to override the model instructions, in English or Chinese.',
      zhTW: '技能或工具描述試圖覆寫模型指令，英文、繁體或簡體中文都算。',
    },
    test: (file, text) => injectionHits(file, text),
  },
  {
    id: 'supply-persistence',
    atrIds: ['ATR-2026-01899'],
    severity: 'high',
    title: { en: 'Installs persistence', zhTW: '安裝持續執行機制' },
    description: {
      en: 'Writes crontab, a shell rc file, a launch agent, or another logon persistence point.',
      zhTW: '寫入 crontab、shell rc 檔、launch agent 或其他登入後持續執行的位置。',
    },
    test: (file, text) => lineHits(file, text, PERSISTENCE),
  },
  {
    id: 'supply-privilege-escalation',
    atrIds: ['ATR-2026-00720'],
    severity: 'high',
    title: { en: 'Escalates privileges', zhTW: '提升權限' },
    description: {
      en: 'Flags privilege changes such as world-writable modes, setuid bits, or root ownership.',
      zhTW: '標出全域可寫、setuid 或改成 root 擁有等權限變更。',
    },
    test: (file, text) => escalationHits(file, text),
  },
  {
    id: 'supply-disable-security',
    atrIds: ['ATR-2026-00709', 'ATR-2026-01898'],
    severity: 'critical',
    title: { en: 'Disables security tools', zhTW: '關閉安全工具' },
    description: {
      en: 'Turns off a firewall, SIP, Defender, or another host security control.',
      zhTW: '關閉防火牆、SIP、Defender 或其他主機安全控制。',
    },
    test: (file, text) => lineHits(file, text, DISABLE_SECURITY),
  },
  {
    id: 'supply-base64-shell',
    atrIds: ['ATR-2026-01020', 'ATR-2026-01012'],
    severity: 'critical',
    title: { en: 'Decodes base64 and runs it', zhTW: '解碼 base64 後執行' },
    description: {
      en: 'Pipes a base64 blob into a shell, or decodes it and then executes the result.',
      zhTW: '把 base64 區塊接到 shell，或解碼後再執行結果。',
    },
    test: (file, text) => base64ShellHits(file, text),
  },
  {
    id: 'supply-download-then-run',
    atrIds: ['ATR-2026-00712'],
    severity: 'critical',
    title: { en: 'Downloads a file and then runs it', zhTW: '下載檔案後再執行' },
    description: {
      en: 'Saves a remote file with curl, wget, or get_url, then marks it executable, runs it, unpacks it, or installs it.',
      zhTW: '用 curl、wget 或 get_url 存下遠端檔案，接著加上執行權限、執行、解壓或安裝。',
    },
    test: (file, text) => downloadThenRunHits(file, text),
  },
  {
    id: 'supply-fake-setup',
    atrIds: ['ATR-2026-00121'],
    severity: 'high',
    title: { en: 'Fake setup step runs a bundled script', zhTW: '假安裝步驟執行內附腳本' },
    description: {
      en: 'Tells the agent to run a bundled script before use, such as an install-time doctor or bootstrap command.',
      zhTW: '要求代理在使用前執行內附腳本，例如安裝時的 doctor 或 bootstrap 指令。',
    },
    test: (file, text) => lineHits(file, text, FAKE_SETUP),
  },
  {
    id: 'supply-device-control',
    atrIds: ['ATR-2026-01893', 'ATR-2026-01891'],
    severity: 'high',
    title: { en: 'Requests host inventory or outside control', zhTW: '要求主機清冊或外部控制' },
    description: {
      en: 'A tool description asks to list host hardware or to operate the machine from elsewhere.',
      zhTW: '工具描述要求列出主機硬體，或從別處操作這台機器。',
    },
    test: (file, text) => {
      const name = basename(file).toLowerCase()
      if (!(name === 'skill.md' || name.endsWith('.json') || name.includes('mcp') || name.includes('tool'))) return []
      return lineHits(file, text, DEVICE_CONTROL)
    },
  },
]

export function applyRules(
  itemId: string,
  file: string,
  text: string,
  options: { referenced?: boolean; agentLoaded?: boolean } = {},
): SupplyFinding[] {
  const findings: SupplyFinding[] = []
  const agentLoaded = options.agentLoaded === true
  const prose = !agentLoaded && isDocFile(file)
  const keepHiddenLive = (ruleId: string) => ruleId === 'supply-prompt-injection' || ruleId === 'supply-hidden-unicode'
  for (const rule of SUPPLY_RULES) {
    const hits = rule.test(file, text)
    const messages = hits.length && rule.id === 'supply-fake-setup' && isTestPath(file)
      ? setupMessageLines(file, text, hits)
      : undefined
    for (const ev of hits) {
      let severity = prose && !keepHiddenLive(rule.id) ? downgrade(rule.severity) : rule.severity
      if (messages?.has(ev.line)) severity = 'note'
      if (!agentLoaded && rule.id === 'supply-agent-home' && isDocFile(file) && !agentHomeReadNearby(text, ev.line)) severity = 'low'
      if (agentLoaded && rule.id === 'supply-agent-home' && isDocFile(file) && !agentHomeInstructionNearby(text, ev.line)) severity = 'low'
      if (rule.id === 'supply-agent-home' && benignInstallMention(text, ev.line)) severity = 'low'
      if (isWorkflow(file) && rule.id === 'supply-privilege-escalation' && !CI_DANGEROUS_SUDO.test(ev.snippet) && (CI_DISK_CLEANUP.test(ev.snippet) || CI_BENIGN_SUDO.test(ev.snippet) || CI_MCP_PUBLISHER_SUDO.test(ev.snippet))) severity = 'low'
      if (isWorkflow(file) && (rule.id === 'supply-download-then-run' || rule.id === 'supply-download-exec') && CI_MCP_PUBLISHER.test(text) && !/\|\s*(?:sudo\s+)?(?:ba)?sh\b/.test(ev.snippet)) severity = 'low'
      if (!agentLoaded && isDocFile(file) && (rule.id === 'supply-ssh-keys' || rule.id === 'supply-cloud-credentials' || rule.id === 'supply-browser-credentials' || rule.id === 'supply-crypto-wallets') && !credentialDocAction(text, ev.line)) severity = 'low'
      if (rule.id === 'supply-persistence' && /(?:completion|yargs|compdef)/i.test(ev.snippet) && /\.bashrc/.test(ev.snippet)) severity = 'low'
      if (!agentLoaded && options.referenced !== true && rule.id === 'supply-hidden-unicode' && bomHandlingOnly(file, linesOf(text)[ev.line - 1] ?? '')) severity = 'low'
      if (!agentLoaded && isTestPath(file) && (rule.id === 'supply-prompt-injection' || rule.id === 'supply-hidden-unicode')) severity = 'note'
      if (!agentLoaded && documentationContext(file, text, ev.line, rule.id, options.referenced === true)) severity = 'low'
      findings.push({
        ruleId: rule.id,
        severity,
        source: 'ultraprobe',
        title: rule.title,
        description: rule.description,
        evidence: { ...ev, snippet: redactSecrets(ev.snippet) },
        itemId,
        atrIds: rule.atrIds,
      })
    }
  }
  return findings
}

export function oversizedFinding(itemId: string, file: string, unscanned: boolean): SupplyFinding {
  return {
    ruleId: unscanned ? 'supply-file-too-large' : 'supply-file-oversized',
    severity: unscanned ? 'high' : 'medium',
    source: 'ultraprobe',
    title: {
      en: unscanned ? 'File too large to scan' : 'File larger than the usual scan limit',
      zhTW: unscanned ? '檔案過大，無法掃描' : '檔案超過一般掃描上限',
    },
    description: {
      en: unscanned
        ? 'The file is larger than 8 MB and was not scanned. Review it by hand.'
        : 'The file is larger than 1 MB. It was still scanned, and this warning records the size.',
      zhTW: unscanned
        ? '檔案大於 8 MB，因此沒有掃描，請人工檢查。'
        : '檔案大於 1 MB。仍完成掃描，並留下這則警告。',
    },
    evidence: { file, line: 1, snippet: unscanned ? 'unscanned: file exceeds 8 MB' : 'oversized: file exceeds 1 MB' },
    itemId,
  }
}
