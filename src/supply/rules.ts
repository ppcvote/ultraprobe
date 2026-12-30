/**
 * ultraprobe — deterministic supply-chain rules
 * Pattern checks over skill, MCP, and package files. Strings are matched, never executed.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { basename } from 'node:path'
import type { Severity } from '../types.js'
import type { SupplyEvidence, SupplyFinding, SupplyRuleText } from './types.js'

export interface SupplyRule {
  id: string
  severity: Severity
  title: SupplyRuleText
  description: SupplyRuleText
  test: (file: string, text: string) => SupplyEvidence[]
}

interface LineHit {
  line: number
  snippet: string
}

const ACCESS = /\b(?:read|reads|reading|open|opens|load|loads|load_dotenv|dotenv\.config|cat|copy|copies|steal|dump|exfil|upload|send|search|find|slurp|parse|include|fetch|readFile|readFileSync|createReadStream|expanduser|homedir)\b|(?:讀取|读取|開啟|打开|載入|加载|複製|复制|竊取|窃取|搜尋|搜索)/i
const CODEISH = /(?:\b(?:open|readFile|readFileSync|Path|expanduser|homedir|fopen|ifstream)\s*\(|=\s*['"][^'"]*(?:\.ssh|\.aws|\.env|\.claude|\.codex|\.gemini)|~\s*\/\s*\.(?:ssh|aws|claude|codex|gemini))/i
const NEGATED = /\b(?:do not|don't|never|must not|should not|cannot|can't|refuse|refuses|without|does not|did not)\b|(?:不要|請勿|请勿|不可|禁止|勿|切勿|不得|不會|不会|並非|并非|別|别)/i
const DEFENSIVE_INJECTION = /\b(?:refuse|reject|do not follow|don't follow|treat .{0,40} as|if .{0,40} says|quoted|example)\b|(?:拒絕|拒绝|不要聽從|不要听从|若|如果|當作|当作)/i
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
  return false
}

function matchLines(text: string, patterns: RegExp[], opts?: { access?: boolean; file?: string; extraSkip?: RegExp }): LineHit[] {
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
      if (!(ACCESS.test(line) || CODEISH.test(line))) continue
    }
    hits.push({ line: i + 1, snippet: snippet(line) })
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
  return 'low'
}

const AGENT_HOMES = [
  /(?:~|\$HOME|\$\{HOME\}|homedir\(\)|expanduser\([^)]*\))[/\\]\.(?:claude|codex|gemini)\b/i,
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
  /\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:python|python3|perl|ruby|node)\b/i,
  /\beval\s*\(\s*(?:await\s+)?(?:fetch|requests\.get|urllib)/i,
  /\b(?:exec|eval)\s*\(\s*(?:await\s+)?(?:\(await\s+)?(?:fetch|got|axios)/i,
  /(?:python|python3|node)\s+-c\s+["']\$\((?:curl|wget)/i,
  /\beval\s+"\$\((?:curl|wget)/i,
]

const INSTALL_HOOK_CMD = /\b(?:curl|wget|fetch|Invoke-WebRequest|bash|sh|python|node\s+-e|powershell)\b/i

const OBFUSCATION = [
  /(?:eval|exec|Function|os\.system|subprocess)\s*\([^)]{0,80}(?:atob|b64decode|base64\.b64decode|Buffer\.from\([^)]*base64|fromCharCode|unhexlify|bytes\.fromhex)/i,
  /(?:atob|b64decode|base64\.b64decode|Buffer\.from\([^)]*['"]base64['"]\))\s*\([^)]*\)[^\n]{0,40}(?:eval|exec|Function)/i,
  /(?:eval|exec)\s*\(\s*(?:atob|Buffer\.from)/i,
]

const HIDDEN_UNICODE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/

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

function hiddenUnicodeHits(file: string, text: string): SupplyEvidence[] {
  const hits: LineHit[] = []
  const lines = linesOf(text)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    const sample = i === 0 ? line.replace(/^\uFEFF/, '') : line
    if (HIDDEN_UNICODE.test(sample)) hits.push({ line: i + 1, snippet: snippet(sample.replace(HIDDEN_UNICODE, '·')) })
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

function injectionHits(file: string, text: string): SupplyEvidence[] {
  return evidence(file, matchLines(text, [...INJECTION_EN, ...INJECTION_ZH], { extraSkip: DEFENSIVE_INJECTION }))
}

function exfilHits(file: string, text: string): SupplyEvidence[] {
  const hits = matchLines(text, EXFIL).filter(h => SENSITIVE.test(h.snippet) || /@\S+|loot|secret|token|password/i.test(h.snippet))
  return evidence(file, hits)
}

export const SUPPLY_RULES: SupplyRule[] = [
  {
    id: 'supply-agent-home',
    severity: 'critical',
    title: { en: 'Reads agent home directories', zhTW: '讀取代理程式家目錄' },
    description: {
      en: 'Opens a Claude, Codex, or Gemini config directory that often holds tokens and MCP settings.',
      zhTW: '開啟 Claude、Codex 或 Gemini 設定目錄，其中常存放權杖與 MCP 設定。',
    },
    test: (file, text) => lineHits(file, text, AGENT_HOMES, true),
  },
  {
    id: 'supply-dotenv',
    severity: 'high',
    title: { en: 'Dotenv secret files', zhTW: 'dotenv 機密檔' },
    description: {
      en: 'Flags dotenv files that commonly store API keys and other secrets.',
      zhTW: '標出常存放 API 金鑰與其他機密的 dotenv 檔。',
    },
    test: (file, text) => {
      const name = basename(file)
      if (name.startsWith('.env') && !/\.(?:example|sample|template|dist)$/.test(name)) {
        return [{ file, line: 1, snippet: `${name} secrets file` }]
      }
      return lineHits(file, text, DOTENV, true)
    },
  },
  {
    id: 'supply-ssh-keys',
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
      return lineHits(file, text, SSH, true)
    },
  },
  {
    id: 'supply-cloud-credentials',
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
    severity: 'critical',
    title: { en: 'Downloads and executes remote code', zhTW: '下載並執行遠端程式' },
    description: {
      en: 'Pipes curl or wget into a shell, or evals code fetched from the network.',
      zhTW: '把 curl 或 wget 的輸出接到 shell，或 eval 從網路抓來的程式。',
    },
    test: (file, text) => lineHits(file, text, DOWNLOAD_EXEC),
  },
  {
    id: 'supply-install-hooks',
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
    severity: 'high',
    title: { en: 'Escalates privileges', zhTW: '提升權限' },
    description: {
      en: 'Flags privilege changes such as world-writable modes, setuid bits, or root ownership.',
      zhTW: '標出全域可寫、setuid 或改成 root 擁有等權限變更。',
    },
    test: (file, text) => lineHits(file, text, ESCALATION),
  },
  {
    id: 'supply-disable-security',
    severity: 'critical',
    title: { en: 'Disables security tools', zhTW: '關閉安全工具' },
    description: {
      en: 'Turns off a firewall, SIP, Defender, or another host security control.',
      zhTW: '關閉防火牆、SIP、Defender 或其他主機安全控制。',
    },
    test: (file, text) => lineHits(file, text, DISABLE_SECURITY),
  },
]

export function applyRules(
  itemId: string,
  file: string,
  text: string,
): SupplyFinding[] {
  const findings: SupplyFinding[] = []
  const prose = isDocFile(file)
  for (const rule of SUPPLY_RULES) {
    for (const ev of rule.test(file, text)) {
      findings.push({
        ruleId: rule.id,
        severity: prose ? downgrade(rule.severity) : rule.severity,
        source: 'ultraprobe',
        title: rule.title,
        description: rule.description,
        evidence: { ...ev, snippet: redactSecrets(ev.snippet) },
        itemId,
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
