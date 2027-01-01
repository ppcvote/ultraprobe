import type { SupplyReport } from '../supply/types.js'

export function formatChanges(lock: NonNullable<SupplyReport['lock']>, zh: boolean): string {
  const lines: string[] = []
  if (lock.mode === 'write') lines.push(zh ? '已寫入 ultraprobe.lock.json' : 'Wrote ultraprobe.lock.json')
  else if (!lock.changes.length) lines.push(zh ? '沒有變更' : 'No changes')
  const labels = { added: '新增', removed: '移除', changed: '修改' }
  for (const change of lock.changes) {
    lines.push((zh ? labels[change.status] : change.status) + '  ' + change.id)
    for (const s of change.sentences ?? []) {
      lines.push((zh ? '  改前 ' : '  before ') + (s.before ?? (zh ? '（無）' : '(none)')))
      lines.push((zh ? '  改後 ' : '  after  ') + (s.after ?? (zh ? '（無）' : '(none)')))
    }
    if (change.sentences?.length === 0) lines.push(zh ? '  工具定義有變更，說明句子相同' : '  Tool definition changed. Description sentences match.')
  }
  return lines.join('\n')
}
