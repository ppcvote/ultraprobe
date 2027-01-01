export const kinds = ['model', 'sdk', 'vector-db', 'mcp', 'skill', 'instruction', 'prompt'] as const
export type Kind = typeof kinds[number]

export interface Item {
  kind: Kind
  name: string
  file: string
  line: number
  confidence: 'high' | 'medium' | 'low'
  provider: string
  destination: string
  version?: string
  ecosystem?: 'npm' | 'pypi'
}

export interface Inventory {
  items: Item[]
  skipped: { file: string; reason: 'size' | 'invalid' | 'read' }[]
  diff?: Changes
}

interface Changes {
  added: Item[]
  removed: Item[]
  changedModels: { before: Item; after: Item }[]
  previouslySkipped: string[]
}

export function item(kind: Kind, name: string, file: string, line: number, fields: Partial<Item> = {}): Item {
  return { kind, name, file, line, confidence: 'high', provider: 'unknown', destination: 'unknown', ...fields }
}

// Compare membership per file. Reformatting, repeated calls and confidence changes
// are not inventory changes.
function identity(i: Item): string {
  return JSON.stringify([i.file, i.kind, i.name, i.ecosystem, i.version, i.provider, i.destination])
}

function index(items: Item[]): Map<string, Item> {
  const entries = new Map<string, Item>()
  for (const i of items) {
    const key = identity(i)
    if (!entries.has(key)) entries.set(key, i)
  }
  return entries
}

function byFile(items: Iterable<Item>): Map<string, Item[]> {
  const models = new Map<string, Item[]>()
  for (const i of items) {
    if (i.kind !== 'model') continue
    const group = models.get(i.file) ?? []
    group.push(i)
    models.set(i.file, group)
  }
  return models
}

function comparable(items: Item[], missing: string[]) {
  const paths = new Set(missing)
  const folders = missing.filter(f => f.endsWith('/'))
  return items.filter(i => !paths.has(i.file) && !folders.some(folder => i.file.startsWith(folder)))
}

export function compare(previous: { items: Item[]; skipped: string[] }, current: Inventory): Changes {
  const removed = index(comparable(previous.items, current.skipped.map(s => s.file)))
  const added = index(comparable(current.items, previous.skipped))
  for (const key of removed.keys()) {
    if (added.delete(key)) removed.delete(key)
  }
  const changedModels: Changes['changedModels'] = []
  const next = byFile(added.values())
  for (const [file, old] of byFile(removed.values())) {
    const now = next.get(file)
    if (old.length !== 1 || now?.length !== 1 || old[0].name === now[0].name) continue
    changedModels.push({ before: old[0], after: now[0] })
    removed.delete(identity(old[0]))
    added.delete(identity(now[0]))
  }
  return { added: [...added.values()], removed: [...removed.values()], changedModels, previouslySkipped: previous.skipped }
}
