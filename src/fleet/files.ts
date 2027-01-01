import { lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { randomUUID } from 'node:crypto'

export interface Client {
  id: string
  name: string
  root: string
  lang: 'en' | 'zh'
  exclude: string[]
  dir: string
}

export const template = {
  clients: [{ id: 'fern-01', name: 'Moonfern Stationery', root: './clients/fern-01', lang: 'en', exclude: ['fixtures'] }],
}

export function local(path: string, base = process.cwd()): string {
  const value = path.replace(/\\/g, '/')
  if (!value.trim() || /[\x00-\x1f]|^\/\/|:/.test(value.replace(/^[a-z]:\//i, '/'))) {
    throw new Error('Use a local file or folder path.')
  }
  return resolve(base, value)
}

export function inside(root: string, file: string): boolean {
  const rel = relative(root, file)
  return !isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + sep)
}

export function stat(path: string) {
  const info = lstatSync(path, { throwIfNoEntry: false })
  if (info?.isSymbolicLink()) throw new Error(`Links are not allowed here: ${path}`)
  return info
}

const limit = 64 * 1024 * 1024
export function readJson(file: string, max = limit) {
  const info = stat(file)
  if (!info?.isFile() || info.size > max) throw new Error(`Expected a file up to ${max} bytes: ${file}`)
  const text = readFileSync(file, 'utf8').replace(/^\uFEFF/, '')
  try { return JSON.parse(text) } catch { throw new Error(`Invalid JSON in ${file}.`) }
}

export function json(data: unknown) {
  const text = JSON.stringify(data, null, 2) + '\n'
  if (Buffer.byteLength(text) > limit) throw new Error('The JSON output exceeds 64 MiB.')
  return text
}

export function save(file: string, text: string, createOnly = false) {
  const options = { flag: 'wx', mode: 0o600 }
  if (createOnly) {
    if (stat(file)) throw new Error(`File already exists. Choose a new filename: ${file}`)
    writeFileSync(file, text, options)
    return
  }
  stat(file)
  const tmp = join(dirname(file), randomUUID() + '.tmp')
  try {
    writeFileSync(tmp, text, options)
    renameSync(tmp, file)
  } finally {
    rmSync(tmp, { force: true })
  }
}

export function clientsFor(config: string): Client[] {
  const dir = realpathSync(dirname(config))
  const data = readJson(config, 1024 * 1024)
  if (!Array.isArray(data?.clients)) throw new Error('Expected a clients array in the fleet config.')
  const clients: Client[] = []
  const base = join(dir, '.ultraprobe', 'fleet')
  for (const row of data.clients) {
    const { id, name, root, lang = 'zh', exclude = [] } = row ?? {}
    if (typeof id !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(id)
      || /^(con|prn|aux|nul|com\d|lpt\d)$/i.test(id) || clients.some(c => c.id.toLowerCase() === id.toLowerCase())) {
      throw new Error('Use unique client IDs with letters, numbers, underscores or hyphens.')
    }
    if (typeof name !== 'string' || !name.trim() || /[\x00-\x1f]/.test(name) || typeof root !== 'string'
      || !root.trim() || !['zh', 'zh-TW', 'en'].includes(lang) || !Array.isArray(exclude)
      || exclude.some(p => typeof p !== 'string' || !p.trim() || /(^|[\\/])\.\.([\\/]|$)|^[\\/]|:/.test(p))) {
      throw new Error(`Check name, root, lang and exclude for ${id}.`)
    }
    const folder = local(root, dir)
    if (inside(folder, base) || inside(base, folder)
      || clients.some(c => inside(c.root, folder) || inside(folder, c.root))) {
      throw new Error(`Use separate project folders outside fleet storage for ${id}.`)
    }
    clients.push({ id, name, root: folder, lang: lang === 'en' ? 'en' : 'zh', exclude, dir: join(base, id) })
  }
  return clients
}

export function checkStorage(c: Client, create = false) {
  const base = dirname(c.dir)
  for (const path of [dirname(base), base, c.dir]) {
    const info = stat(path)
    if (!info && create) mkdirSync(path, { mode: 0o700 })
    if (info && !info.isDirectory()) throw new Error(`Expected a directory: ${path}`)
  }
}
