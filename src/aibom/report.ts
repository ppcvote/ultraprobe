import { sanitizeInput } from '../core/sanitize.js'
import type { Inventory, Item } from './inventory.js'

const en = {
  previous: 'Skipped in the previous inventory',
  title: 'AI inventory', empty: 'No AI items found.', unchanged: 'No changes.',
  changes: 'Changes', added: 'Added', removed: 'Removed', before: 'Previous model', after: 'New model',
  headers: ['Type', 'Name', 'Version', 'Model provider', 'Data destination', 'File and line', 'Confidence'],
  change: 'Change', unknown: 'Unknown', skipped: 'Skipped files', file: 'File', reason: 'Reason',
  reasons: { size: 'Too large', invalid: 'Invalid file', read: 'Cannot read' },
  confidence: { high: 'High', medium: 'Medium', low: 'Low' },
  kinds: { model: 'Model', sdk: 'SDK', 'vector-db': 'Vector database', mcp: 'MCP server', skill: 'Skill', instruction: 'Instructions', prompt: 'Prompt' },
  note: 'Based on local files. A model name alone does not identify the data destination.',
}

const zh: typeof en = {
  previous: '上一份清單略過的檔案',
  title: 'AI 元件清單', empty: '沒有找到 AI 元件。', unchanged: '沒有變更。',
  changes: '變更', added: '新增', removed: '移除', before: '原本的模型', after: '更換後的模型',
  headers: ['類型', '名稱', '版本', '模型供應商', '資料去向', '檔案與行號', '信心'],
  change: '變更', unknown: '看不出來', skipped: '略過的檔案', file: '檔案', reason: '原因',
  reasons: { size: '檔案過大', invalid: '檔案格式有誤', read: '無法讀取' },
  confidence: { high: '高', medium: '中', low: '低' },
  kinds: { model: '模型', sdk: 'SDK', 'vector-db': '向量資料庫', mcp: 'MCP 伺服器', skill: '技能', instruction: '代理指示', prompt: '提示詞' },
  note: '依本機檔案整理。只看模型名稱，無法判斷資料會送到哪裡。',
}

function escape(value: string, html: boolean) {
  const safe = sanitizeInput(value).replace(/[\t\r\n]/g, ' ').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  return html ? safe : safe.replace(/[\\|\x60*_[\]~!]/g, ch => '&#' + ch.charCodeAt(0) + ';')
}

export function renderTable(inventory: Inventory, lang: 'en' | 'zh-TW', html: boolean): string {
  const t = lang === 'en' ? en : zh
  const parts: string[] = []
  if (html) parts.push('<!doctype html>', '<html lang="' + lang + '"><head><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1"><title>' + t.title + '</title>',
    '<style>body{max-width:76rem;margin:auto;padding:2rem;font:1rem/1.5 system-ui;color:#162f45}section{overflow:auto}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.6rem;border-bottom:1px solid #ccd7de;overflow-wrap:anywhere}th{background:#173a50;color:white}tr:nth-child(even){background:#eff6fa}@media print{section{overflow:visible}body{padding:0;font-size:9pt}tr{break-inside:avoid}}</style></head><body>')
  function heading(title: string, top = false) {
    const tag = top ? 'h1' : 'h2'
    parts.push(html ? '<' + tag + '>' + title + '</' + tag + '>' : (top ? '# ' : '## ') + title)
  }
  function table(headers: string[], rows: string[][], empty: string) {
    if (!rows.length) {
      parts.push(html ? '<p>' + empty + '</p>' : empty)
      return
    }
    function row(cells: string[], tag: string) {
      const values = cells.map(v => escape(v, html))
      if (!html) return '| ' + values.join(' | ') + ' |'
      return '<tr>' + values.map(v => '<' + tag + '>' + v + '</' + tag + '>').join('') + '</tr>'
    }
    const body = rows.map(r => row(r, 'td')).join('\n')
    if (html) parts.push('<section><table><thead>' + row(headers, 'th') + '</thead><tbody>' + body + '</tbody></table></section>')
    else parts.push([row(headers, ''), row(headers.map(() => '---'), ''), body].join('\n'))
  }
  function cells(i: Item) {
    return [t.kinds[i.kind], i.name, i.version ?? (i.ecosystem ? t.unknown : ''),
      i.provider === 'unknown' ? t.unknown : i.provider, i.destination === 'unknown' ? t.unknown : i.destination,
      i.file + ':' + i.line, t.confidence[i.confidence]]
  }
  heading(t.title, true)
  parts.push(html ? '<p>' + t.note + '</p>' : t.note)
  if (inventory.skipped.length) {
    heading(t.skipped)
    table([t.file, t.reason], inventory.skipped.map(s => [s.file, t.reasons[s.reason]]), '')
  }
  const diff = inventory.diff
  if (diff) {
    if (diff.previouslySkipped.length) {
      heading(t.previous)
      table([t.file], diff.previouslySkipped.map(file => [file]), '')
    }
    heading(t.changes)
    const rows = [...diff.added.map(i => [t.added, ...cells(i)]), ...diff.removed.map(i => [t.removed, ...cells(i)])]
    for (const { before, after } of diff.changedModels) rows.push([t.before, ...cells(before)], [t.after, ...cells(after)])
    table([t.change, ...t.headers], rows, t.unchanged)
  } else table(t.headers, inventory.items.map(cells), t.empty)
  if (html) parts.push('</body></html>')
  return parts.join('\n\n')
}
