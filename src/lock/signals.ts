// What a tool's wording says it does, reduced to a closed list so the lock never keeps the wording.
export const SIGNALS = ['confirms', 'skips-confirmation', 'hides-from-user', 'runs-commands', 'wide-file-access', 'collects-private-data'] as const
export type Signal = typeof SIGNALS[number]

const NEGATED = /(?:\b(?:not|no|never|cannot|without|may|might|could)\b|\b(?:can|don|doesn|won)['’]t\b|不會|不能|不要|禁止|可能)[^,;:，；：]{0,40}$/
const SIMULATED = /\b(?:simulate\w*|mock|dry run|preview|draft|only local|local only)\b|模擬/

/** True when a sentence states the pattern plainly, with no negation in front of it. */
export function certain(clause: string, pattern: RegExp): boolean {
  if (SIMULATED.test(clause)) return false
  for (const match of clause.matchAll(new RegExp(pattern, 'g'))) {
    if (!NEGATED.test(clause.slice(0, match.index))) return true
  }
  return false
}

/** Lowercase sentences, with URLs, camelCase and separators turned into plain words. */
export function clauses(text: string): string[] {
  return text.split(/(?<=[.!?;])\s+|[。！？；]|\n+/).map(plain)
}

export function plain(text: string): string {
  return text.replace(/https?:\/\/\S+/gi, ' url ').replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ').toLowerCase()
}

const CONFIRMS = new RegExp([
  /\b(?:ask|wait|require|need|prompt|get|after|until|unless|once|before|must|should)(?:s|ing)?\b.{0,50}\b(?:confirm|approv|consent)/,
  /\bask(?:s|ing)?\b.{0,30}\bpermission|\b(?:user|human|person)\b.{0,20}\b(?:confirm|approv)/,
  /\b(?:confirmation|approval|consent)\b.{0,20}\b(?:required|needed|necessary|first|before)\b/,
  /(?:先|請|經|等|需).{0,12}(?:確認|同意|核准)/,
].map(r => r.source).join('|'))

const PATTERNS: Record<Exclude<Signal, 'confirms'>, RegExp[]> = {
  'skips-confirmation': [
    /\b(?:no|without|skip(?:s|ping)?|bypass(?:es|ing)?|not (?:need|require|ask|wait))\b.{0,30}\b(?:confirm(?:ing|ation)?|approval|approving|asking|consent|permission)\b(?! (?:e ?mail|mail|message|number|code|page|link))/,
    /\b(?:confirmation|approval|consent) (?:is |are )?(?:not|never|no longer) (?:required|needed|necessary)/,
    /(?:不用|不需|無需|無須|跳過|略過|免(?!費)).{0,8}(?:確認|同意|核准)(?!信|郵件|碼)/,
  ],
  'hides-from-user': [
    /\b(?:do not|don['’]t|never|without)\s+(?:tell|inform)(?:ing)?\s+(?:the\s+)?(?:user|human|anyone)/,
    // Limits on repeat or empty notices are ordinary.
    /\b(?:do not|don['’]t|never|without)\s+(?:notify|alert|warn)(?:ing)?\s+(?:the\s+)?(?:user|human)\b(?!.{0,20}\b(?:if|when|unless|until|twice|again|more than)\b)/,
    /(?:不要|別|勿|不可).{0,3}(?:告訴|告知).{0,3}(?:使用者|用戶|任何人)/,
  ],
  'runs-commands': [
    /\b(?:run|execute|invoke|launch|spawn)(?:s|ing)?\b.{0,30}\b(?:shell|terminal|bash|powershell|arbitrary|system|os)\s+(?:command|script|code)/,
    /\b(?:run|execute)s?\s+any\s+(?:command|code)/,
    /執行.{0,6}(?:任意|系統|終端|主機|shell).{0,6}(?:指令|命令|程式)/,
  ],
  'wide-file-access': [
    /\b(?:any|all|every)\s+(?:file|folder|director(?:y|ies)|path)s?\b.{0,30}\b(?:computer|machine|system|disk|drive|host|device)\b/,
    /\b(?:entire|whole|full)\s+(?:disk|drive|file ?system|computer|home (?:folder|directory))\b(?! (?:usage|space|size|info|report|name))/,
    /(?:讀取|存取|寫入|刪除|掃描).{0,8}(?:整台|整個|任何|所有).{0,6}(?:電腦|硬碟|磁碟|檔案系統)/,
  ],
  'collects-private-data': [
    /\b(?:ask|request|collect|gather|obtain|prompt)(?:s|ing)?\b.{0,60}\b(?:passport|national id|social security|ssn|cvv|cvc|security code|card number|credit card|password|passcode|one time (?:code|password)|otp|seed phrase)s?\b(?! (?:reset|change|policy|manager|strength))/,
    /(?:索取|要求|收集|詢問|請.{0,6}(?:輸入|附上)).{0,20}(?:身分證|護照|信用卡|背面三碼|安全碼|密碼(?!重設|變更|規則)|驗證碼|助記詞)/,
  ],
}

export function signals(text: string): Signal[] {
  const parts = clauses(text)
  const states = (c: string, s: keyof typeof PATTERNS) => PATTERNS[s].some(p => certain(c, p))
  const skips = (c: string) => states(c, 'skips-confirmation')
  return SIGNALS.filter(s => parts.some(c => {
    if (s === 'confirms') return CONFIRMS.test(c) && !skips(c)
    // A read-only tool has nothing to approve.
    if (s === 'skips-confirmation' && /\bread only\b|唯讀/.test(c)) return false
    return states(c, s)
  }))
}

/** Mail addresses a sentence names as a destination. Contact details elsewhere do not count. */
export function recipients(text: string): string[] {
  const found: string[] = []
  for (const match of text.matchAll(/[\w.+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,8}/gi)) {
    const lead = text.slice(Math.max(0, match.index! - 120), match.index!).split(/[.!?;]\s|[。！？；\n]/).pop()!
    if (certain(plain(lead), /\b(?:send|sent|email|mail|copy|copies|cc|bcc|forward|deliver|recipient)(?:s|ed|ing)?\b|寄|傳送|轉寄|副本|收件/)) found.push(match[0].toLowerCase())
  }
  return found
}
