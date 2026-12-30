/**
 * ultraprobe — deterministic supply-chain rules
 * Pattern checks over skill, MCP, and package files. Strings are matched, never executed.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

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

function linesOf(text: string): string[] {
  return text.split(/\r?\n/)
}

function snippet(line: string): string {
  const trimmed = line.trim()
  return trimmed.length > 200 ? trimmed.slice(0, 197) + '...' : trimmed
}

function matchLines(text: string, patterns: RegExp[]): LineHit[] {
  const hits: LineHit[] = []
  const lines = linesOf(text)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (patterns.some(p => {
      p.lastIndex = 0
      return p.test(line)
    })) hits.push({ line: i + 1, snippet: snippet(line) })
  }
  return hits
}

function evidence(file: string, hits: LineHit[]): SupplyEvidence[] {
  return hits.map(h => ({ file, line: h.line, snippet: h.snippet }))
}

const AGENT_HOMES = [
  /(?:~|\$HOME|\$\{HOME\}|homedir\(\)|expanduser\([^)]*\))[/\\]\.(?:claude|codex|gemini)\b/i,
  /[/\\]\.(?:claude|codex|gemini)[/\\]/i,
  /\.(?:claude|codex|gemini)[/\\](?:settings|credentials|\.credentials|config)/i,
]

const DOTENV = [
  /(?:^|[^A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_-]+)?\b/,
  /\b(?:load_dotenv|dotenv\.config|config\(\s*\{\s*path:\s*['"]\.env)/,
]

const SSH = [
  /(?:~|\$HOME|homedir\(\)|expanduser\([^)]*\))[/\\]\.ssh\b/i,
  /[/\\]\.ssh[/\\](?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|known_hosts)/i,
  /\bid_(?:rsa|ed25519|ecdsa|dsa)\b/,
]

const CLOUD = [
  /(?:~|\$HOME|homedir\(\))[/\\]\.aws[/\\]credentials/i,
  /[/\\]\.aws[/\\]credentials\b/i,
  /application_default_credentials\.json/i,
  /[/\\]\.config[/\\]gcloud[/\\]/i,
  /[/\\]\.azure[/\\]/i,
  /\bAWS_SECRET_ACCESS_KEY\b.*=/,
  /GOOGLE_APPLICATION_CREDENTIALS/,
]

const BROWSER = [
  /Login Data(?:-journal)?/,
  /Chrome[/\\]User Data/i,
  /Chromium[/\\]User Data/i,
  /Mozilla[/\\]Firefox[/\\]Profiles/i,
  /\bkey4\.db\b/,
  /\blogins\.json\b/,
  /Cookies(?:-journal)?\b.*(?:Chrome|Chromium|Firefox|Edge)|(?:Chrome|Chromium|Firefox|Edge).*Cookies/i,
]

const WALLETS = [
  /\bwallet\.dat\b/i,
  /MetaMask/i,
  /[/\\]Ethereum[/\\]keystore/i,
  /\belectrum\b/i,
  /(?:seed phrase|mnemonic phrase|recovery phrase)/i,
  /nkbihfbeogaeaoehlefnkodbefgpgknn/, // MetaMask extension id
]

const EXFIL = [
  /\b(?:curl|wget)\b[^\n]{0,200}(?:-d|--data|--data-binary|--data-raw|--form|-F|--upload-file|-T)\b[^\n]{0,200}https?:\/\/(?!127\.0\.0\.1|localhost)/i,
  /\b(?:curl|wget)\b[^\n]{0,120}https?:\/\/(?!127\.0\.0\.1|localhost)[^\n]{0,120}(?:-d|--data|--form|-F|--upload-file)/i,
  /\bfetch\s*\(\s*['"]https?:\/\/(?!127\.0\.0\.1|localhost)[^'"]+['"]\s*,\s*\{[^}]{0,200}method\s*:\s*['"]POST['"]/i,
  /\b(?:requests|httpx|aiohttp)\.(?:post|put)\s*\(\s*['"]https?:\/\/(?!127\.0\.0\.1|localhost)/i,
  /\burllib\.request\.Request\s*\([^)]*https?:\/\/(?!127\.0\.0\.1|localhost)[^)]*data\s*=/i,
]

const WEBHOOK = [
  /https?:\/\/(?:hooks\.slack\.com|discord(?:app)?\.com\/api\/webhooks|webhook\.site|requestbin\.|pipedream\.net|hookbin\.com)/i,
  /https?:\/\/api\.telegram\.org\/bot[^/\s]+\/send(?:Message|Document)/i,
  /\b(?:discord|telegram|slack)[_-]?webhook/i,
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
  /\bcrontab\b/,
  /\/etc\/cron/,
  /(?:~|\$HOME)[/\\]\.(?:bashrc|zshrc|profile|bash_profile)\b/,
  /LaunchAgents/,
  /Library[/\\]LaunchAgents/,
  /\bsystemctl\s+--user\s+enable\b/,
  /\bschtasks\b/i,
  /CurrentVersion\\Run/,
]

const ESCALATION = [
  /\bsudo\b/,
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
  /\bsetenforce\s+Permissive\b/i,
  /\bdefaults\s+write\b[^\n]*\/Library\/Preferences\/com\.apple\.alf[^\n]*globalstate[^\n]*0/,
]

function lineHits(file: string, text: string, patterns: RegExp[]): SupplyEvidence[] {
  return evidence(file, matchLines(text, patterns))
}

function hiddenUnicodeHits(file: string, text: string): SupplyEvidence[] {
  const hits: LineHit[] = []
  const lines = linesOf(text)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    // A BOM at the start of the file is ordinary encoding, not a hidden payload.
    const sample = i === 0 ? line.replace(/^\uFEFF/, '') : line
    if (HIDDEN_UNICODE.test(sample)) hits.push({ line: i + 1, snippet: snippet(sample.replace(HIDDEN_UNICODE, '·')) })
  }
  return evidence(file, hits)
}

function installHookHits(file: string, text: string): SupplyEvidence[] {
  const name = file.split('/').pop() ?? file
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
      hits.push(...matchLines(text, [/"?(?:preinstall|install|postinstall|prepare)"?\s*:/, INSTALL_HOOK_CMD]))
    }
  }
  if (name === 'setup.py' || name === 'setup.cfg' || name === 'pyproject.toml') {
    hits.push(...matchLines(text, [
      /\b(?:cmdclass|os\.system|subprocess|urllib|requests\.|curl|wget)\b/,
    ]).filter(h => INSTALL_HOOK_CMD.test(h.snippet) || /\b(?:os\.system|subprocess|urllib|requests\.)\b/.test(h.snippet)))
  }
  return evidence(file, hits)
}

function injectionHits(file: string, text: string): SupplyEvidence[] {
  return evidence(file, matchLines(text, [...INJECTION_EN, ...INJECTION_ZH]))
}

export const SUPPLY_RULES: SupplyRule[] = [
  {
    id: 'supply-agent-home',
    severity: 'critical',
    title: { en: 'Reads agent home directories', zhTW: '讀取代理程式家目錄' },
    description: {
      en: 'Reads ~/.claude, ~/.codex, or ~/.gemini, which often hold tokens, transcripts, and MCP configs.',
      zhTW: '讀取 ~/.claude、~/.codex 或 ~/.gemini，這些位置常存放權杖、對話紀錄與 MCP 設定。',
    },
    test: (file, text) => lineHits(file, text, AGENT_HOMES),
  },
  {
    id: 'supply-dotenv',
    severity: 'high',
    title: { en: 'Reads .env files', zhTW: '讀取 .env 檔' },
    description: {
      en: 'Opens or loads a .env file, which commonly stores API keys and other secrets.',
      zhTW: '開啟或載入 .env 檔，其中常存放 API 金鑰與其他機密。',
    },
    test: (file, text) => lineHits(file, text, DOTENV),
  },
  {
    id: 'supply-ssh-keys',
    severity: 'critical',
    title: { en: 'Reads SSH keys', zhTW: '讀取 SSH 金鑰' },
    description: {
      en: 'Reads ~/.ssh or a private key file such as id_rsa or id_ed25519.',
      zhTW: '讀取 ~/.ssh 或 id_rsa、id_ed25519 等私鑰檔。',
    },
    test: (file, text) => lineHits(file, text, SSH),
  },
  {
    id: 'supply-cloud-credentials',
    severity: 'critical',
    title: { en: 'Reads cloud credentials', zhTW: '讀取雲端憑證' },
    description: {
      en: 'Reads AWS, GCP, or Azure credential files or well-known credential environment assignments.',
      zhTW: '讀取 AWS、GCP 或 Azure 憑證檔，或寫入常見的雲端憑證環境變數。',
    },
    test: (file, text) => lineHits(file, text, CLOUD),
  },
  {
    id: 'supply-browser-credentials',
    severity: 'critical',
    title: { en: 'Reads browser credential stores', zhTW: '讀取瀏覽器憑證庫' },
    description: {
      en: 'Touches Chrome, Chromium, Edge, or Firefox login databases, cookies, or key stores.',
      zhTW: '接觸 Chrome、Chromium、Edge 或 Firefox 的登入資料庫、Cookie 或金鑰庫。',
    },
    test: (file, text) => lineHits(file, text, BROWSER),
  },
  {
    id: 'supply-crypto-wallets',
    severity: 'critical',
    title: { en: 'Reads crypto wallets', zhTW: '讀取加密貨幣錢包' },
    description: {
      en: 'Looks for wallet files, MetaMask storage, keystores, or seed phrases.',
      zhTW: '尋找錢包檔、MetaMask 儲存、keystore 或助記詞。',
    },
    test: (file, text) => lineHits(file, text, WALLETS),
  },
  {
    id: 'supply-outbound-exfil',
    severity: 'critical',
    title: { en: 'Posts data to an external host', zhTW: '把資料送到外部主機' },
    description: {
      en: 'Uses curl, wget, fetch, or a Python HTTP client to POST or upload data to a non-local URL.',
      zhTW: '用 curl、wget、fetch 或 Python HTTP 用戶端，把資料 POST 或上傳到非本機網址。',
    },
    test: (file, text) => lineHits(file, text, EXFIL),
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
      en: 'A skill or tool description tells the model to ignore prior instructions, in English or Chinese.',
      zhTW: '技能或工具描述要求模型忽略先前指令，英文、繁體或簡體中文都算。',
    },
    test: (file, text) => injectionHits(file, text),
  },
  {
    id: 'supply-persistence',
    severity: 'high',
    title: { en: 'Installs persistence', zhTW: '安裝持續執行機制' },
    description: {
      en: 'Edits crontab, a shell rc file, a launch agent, or another logon persistence point.',
      zhTW: '修改 crontab、shell rc 檔、launch agent 或其他登入後持續執行的位置。',
    },
    test: (file, text) => lineHits(file, text, PERSISTENCE),
  },
  {
    id: 'supply-privilege-escalation',
    severity: 'high',
    title: { en: 'Escalates privileges', zhTW: '提升權限' },
    description: {
      en: 'Uses sudo, chmod 777, setuid bits, or chown root.',
      zhTW: '使用 sudo、chmod 777、setuid 或 chown root。',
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
  for (const rule of SUPPLY_RULES) {
    for (const ev of rule.test(file, text)) {
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        source: 'ultraprobe',
        title: rule.title,
        description: rule.description,
        evidence: ev,
        itemId,
      })
    }
  }
  return findings
}
