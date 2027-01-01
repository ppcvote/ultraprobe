import { kinds, type Inventory, type Item } from './inventory.js'

const namespace = 'ultraprobe:aibom:'
const schema = 'http://cyclonedx.org/schema/bom-1.7.schema.json'

function property(key: string, value: string) {
  return { name: namespace + key, value }
}

function componentType(kind: Item['kind']) {
  if (kind === 'model') return 'machine-learning-model'
  if (kind === 'sdk' || kind === 'vector-db') return 'library'
  return 'file'
}

export function cycloneDx(inventory: Inventory) {
  const components = []
  const services = []
  const properties = [property('format', '1')]
  for (const [index, entry] of inventory.items.entries()) {
    const { name, version, ...fields } = entry
    const common = {
      'bom-ref': 'aibom-' + (index + 1),
      name,
      properties: Object.entries(fields).map(([key, value]) => property(key, String(value))),
    }
    if (entry.kind === 'mcp') services.push(common)
    else components.push({
      ...common,
      type: componentType(entry.kind),
      ...(version && { version }),
      ...(entry.provider !== 'unknown' && { manufacturer: { name: entry.provider } }),
    })
  }
  for (const skip of inventory.skipped) properties.push(property('skipped', JSON.stringify(skip)))
  if (inventory.diff) properties.push(property('diff', JSON.stringify(inventory.diff)))
  return { $schema: schema, bomFormat: 'CycloneDX', specVersion: '1.7', version: 1, components, services, properties }
}

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

function fields(properties: unknown): Record<string, string> {
  if (!Array.isArray(properties)) throw new Error('Missing properties')
  const result: Record<string, string> = Object.create(null)
  for (const field of properties) {
    if (!record(field) || typeof field.name !== 'string' || typeof field.value !== 'string') throw new Error('Invalid property')
    if (field.name.startsWith(namespace)) result[field.name.slice(namespace.length)] = field.value
  }
  return result
}

function readItem(value: unknown): Item {
  if (!record(value) || !kinds.some(k => k === value.kind)
    || typeof value.file !== 'string' || !value.file || typeof value.name !== 'string' || !value.name
    || typeof value.line !== 'number' || !Number.isSafeInteger(value.line) || value.line < 1
    || typeof value.provider !== 'string' || typeof value.destination !== 'string'
    || !['high', 'medium', 'low'].some(c => c === value.confidence)
    || (value.version !== undefined && typeof value.version !== 'string')
    || (value.ecosystem !== undefined && value.ecosystem !== 'npm' && value.ecosystem !== 'pypi')) {
    throw new Error('Invalid inventory item')
  }
  const { name, kind, file, line, provider, destination, confidence, version, ecosystem } = value
  return { name, kind, file: file.replace(/\\/g, '/'), line, provider, destination, confidence, version, ecosystem } as Item
}

function readComponent(value: unknown, service: boolean): Item {
  if (!record(value)) throw new Error('Invalid component')
  const data = fields(value.properties)
  const entry = readItem({ ...data, name: value.name, line: Number(data.line), version: value.version })
  if (service !== (entry.kind === 'mcp') || (!service && value.type !== componentType(entry.kind))) {
    throw new Error('Invalid component type')
  }
  return entry
}

function skippedFiles(value: unknown): string[] {
  if (!Array.isArray(value)) throw new Error('Invalid skipped files')
  return value.map(skip => {
    if (!record(skip) || typeof skip.file !== 'string' || !skip.file) throw new Error('Invalid skipped file')
    return skip.file.replace(/\\/g, '/')
  })
}

export function previousInventory(value: unknown): { items: Item[]; skipped: string[] } {
  if (record(value)) {
    if (value.bomFormat === 'CycloneDX' && value.specVersion === '1.7' && fields(value.properties).format === '1'
      && Array.isArray(value.components) && Array.isArray(value.services) && Array.isArray(value.properties)) {
      const skipped = value.properties.filter(p => p.name === namespace + 'skipped').map(p => JSON.parse(p.value))
      return {
        items: [...value.components.map(v => readComponent(v, false)), ...value.services.map(v => readComponent(v, true))],
        skipped: skippedFiles(skipped),
      }
    }
    if (value.format === 'ultraprobe-aibom' && value.version === 1 && Array.isArray(value.items)) {
      return { items: value.items.map(readItem), skipped: skippedFiles(value.skipped) }
    }
  }
  throw new Error('Unsupported inventory')
}
