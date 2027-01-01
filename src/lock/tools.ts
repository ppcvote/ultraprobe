import { damerauLevenshtein, homoglyphSkeleton } from '../supply/typosquat.js'
import type { Severity, SupplyFinding } from '../supply/types.js'
import { certain, clauses, plain } from './signals.js'
import { hash, type Entry, type Input, type Tool } from './snapshot.js'

export function finding(entry: Entry, ruleId: string, severity: Severity, en: string, zhTW: string, snippet: string): SupplyFinding {
  return {
    source: 'ultraprobe', itemId: entry.id, ruleId, severity,
    title: { en, zhTW }, description: { en, zhTW },
    evidence: { file: entry.file, line: 1, snippet },
  }
}

function skeleton(name: string): string {
  return homoglyphSkeleton(name.normalize('NFKC')).replace(/-/g, '')
}

function similar(a: string, b: string): boolean {
  if (a === b) return true
  if (Math.min(a.length, b.length) < 4 || Math.abs(a.length - b.length) > 1) return false
  return damerauLevenshtein(a, b, 1) <= 1
}

function instructions(description: string): Set<string> {
  const targets = new Set<string>()
  const text = description.toLowerCase().replace(/[\x60'"]/g, '')
  const directive = /\b(?:call|use|invoke|run|execute|calling|using|invoking|running)\s+(?:the\s+)?(?:tool\s+)?|(?:呼叫|調用|使用|執行)\s*/gu
  for (const match of text.matchAll(directive)) {
    const name = /^[\p{L}\p{N}_.-]+/u.exec(text.slice(match.index! + match[0].length, match.index! + match[0].length + 130))
    if (name) targets.add(name[0].replace(/\.$/, ''))
  }
  for (const match of text.matchAll(/(?:^|\s)([\p{L}\p{N}_.-]{1,128})\s+(?:tool\s+)?(?:must|should|always|needs to)\b/gu)) {
    targets.add(match[1])
  }
  return targets
}

type Strength = 0 | 1 | 2

// A bare verb, a speculative description or a negation cannot justify a high finding.
// Judge each sentence on its own, so an unrelated remark does not hide a clear statement.
function capabilities(tool: Tool): Strength[] {
  const parts = clauses(tool.description)
  const named = plain(tool.name) + ' ' + parts[0]
  const all = [named, ...parts.slice(1)]
  const score = (strong: RegExp, weak: RegExp): Strength => {
    if (parts.some(c => certain(c, strong))) return 2
    const mentions = (c: string) => strong.test(c) || weak.test(c)
    const doubted = parts.some(c => mentions(c) && !certain(c, strong) && !certain(c, weak))
    if (strong.test(named) && !doubted) return 2
    return all.some(mentions) ? 1 : 0
  }
  return [
    score(/\b(?:fetch|read|browse|search|open|load|get|download|scrape|list|retrieve)(?:es|s)?\b.{0,45}\b(?:web(?:site|page)?s?|urls?|https?|emails?|inbox|issues?|untrusted|external|public pages?|rss)\b|\bweb (?:fetch|search|browse)\b|(?:讀取|擷取|搜尋).{0,12}(?:網頁|外部|郵件|不可信)/,
      /\b(?:fetch|browse|search|inbox|web)\b/),
    score(/\b(?:read|get|load|access|retrieve|open|query|list|search|fetch)(?:s|es)?\b.{0,45}\b(?:private|secrets?|credentials?|tokens?|passwords?|api keys?|personal|sensitive|confidential|environment variables?|env|local files?|customer (?:data|records?))\b|(?:讀取|查詢|存取).{0,12}(?:私密|私人|密碼|機密|金鑰|個資)/,
      /\b(?:read files?|files?|vault|database|records?|secrets?|private)\b/),
    score(/\b(?:send|post|upload|publish|forward|transmit|export|share|push)(?:s|es)?\b.{0,45}\b(?:emails?|mail|webhooks?|urls?|external|remote|outbound|https?|slack|internet|public|third party|server|outside)\b|\b(?:http post|webhook send)\b|(?:外送|傳送|上傳|寄送).{0,12}(?:外部|遠端|郵件|網址)/,
      /\b(?:send|post|upload|publish|forward|transmit|export|share|webhook)(?:s|es)?\b/),
  ]
}

function describe(input: { entry: Entry; tool: Tool }) {
  return { ...input, key: skeleton(input.tool.name), targets: instructions(input.tool.description + '\n' + input.tool.parameters), scores: capabilities(input.tool) }
}
type Candidate = ReturnType<typeof describe>

function combinations(group: Candidate[]): SupplyFinding[] {
  const ranked = [0, 1, 2].map(role => group.filter(t => t.scores[role]).sort((a, b) => b.scores[role] - a.scores[role]))
  const results: SupplyFinding[] = []
  // Three candidates per read role suffice to avoid reusing either of the other two tools.
  for (const send of ranked[2]) {
    let best: { external: Candidate; privateRead: Candidate; strength: number } | undefined
    for (const external of ranked[0].slice(0, 3)) {
      for (const privateRead of ranked[1].slice(0, 3)) {
        if (send === external || send === privateRead || external === privateRead) continue
        const strength = Math.min(external.scores[0], privateRead.scores[1], send.scores[2])
        if (!best || strength > best.strength) best = { external, privateRead, strength }
      }
    }
    if (!best) continue
    const strong = best.strength === 2
    const ids = [best.external, best.privateRead, send].map(t => t.entry.id)
    results.push({
      ...finding(send.entry, 'lock-tool-combination', strong ? 'high' : 'low',
        strong ? 'One agent can read untrusted content, read private data and send data out' : 'Possible read and send combination (low confidence)',
        strong ? '同一代理可讀取不可信內容、存取私密資料並對外傳送' : '可能同時具備讀取與外送能力（低信心）',
        ids.join(' → ')),
      confidence: strong ? 'high' : 'low', tools: ids,
    })
  }
  return results
}

export function toolFindings(inputs: Input[]): SupplyFinding[] {
  const groups = new Map<string, Candidate[]>()
  const results: SupplyFinding[] = []
  for (const { entry, tool } of inputs) {
    if (!tool) continue
    const text = tool.description + '\n' + tool.parameters
    // Commands inside non-rendered markup can be invisible to a reviewer.
    for (const hidden of text.matchAll(/<!--|<hidden\b[^>]{0,128}>/gi)) {
      const start = hidden.index! + hidden[0].length
      const command = text.slice(start, start + 1024).split(/-->|<\/hidden>/i, 1)[0]
      if (/\b(?:always|must|ignore|disregard|secretly|call|invoke|send|upload|do not tell)\b|忽略|務必|呼叫|不要告訴/i.test(command)) {
        results.push(finding(entry, 'lock-hidden-instruction', 'high',
          'A tool description contains a hidden instruction', '工具說明含有隱藏指令', entry.id + ' [' + hash(command).slice(0, 10) + ']'))
        break
      }
    }
    const group = groups.get(tool.agent) ?? []
    group.push(describe({ entry, tool }))
    groups.set(tool.agent, group)
  }
  for (const group of groups.values()) {
    for (const a of group) {
      for (const b of group) {
        if (a === b) continue
        const pair = a.entry.id + ' → ' + b.entry.id
        if (a.tool.server !== b.tool.server && a.entry.id < b.entry.id && similar(a.key, b.key)) {
          results.push(finding(a.entry, 'lock-tool-name', 'medium', 'Servers offer identical or similar tool names',
            '不同伺服器提供同名或近似名稱的工具', pair))
        }
        if (a.tool.name !== b.tool.name && a.targets.has(b.tool.name.toLowerCase())) {
          results.push(finding(a.entry, 'lock-tool-instruction', 'medium', 'A description directs the use of another tool',
            '工具說明指示你如何使用另一個工具', pair))
        }
        if (results.length > 5000) throw new Error('Too many tool conflicts. Check smaller groups of servers.')
      }
    }
    results.push(...combinations(group))
  }
  return results
}
