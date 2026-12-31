/**
 * ultraprobe — extract a package archive into a directory without following
 * links or leaving the destination. Uses node:zlib only. Never executes files.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { gunzipSync, inflateRawSync } from 'node:zlib'
import { HARD_FILE_BYTES } from './discover.js'

export const MAX_ARCHIVE_ENTRIES = 2_000
export const MAX_ARCHIVE_FILE_BYTES = HARD_FILE_BYTES
export const MAX_ARCHIVE_TOTAL_BYTES = 32 * 1024 * 1024

export class ArchiveError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ArchiveError'
  }
}

interface Caps {
  entries: number
  total: number
}

function bump(caps: Caps, size: number, label: string): void {
  caps.entries++
  if (caps.entries > MAX_ARCHIVE_ENTRIES) {
    throw new ArchiveError(`Archive has more than ${MAX_ARCHIVE_ENTRIES} entries.`)
  }
  if (size > MAX_ARCHIVE_FILE_BYTES) {
    throw new ArchiveError(`${label} is larger than ${MAX_ARCHIVE_FILE_BYTES} bytes.`)
  }
  caps.total += size
  if (caps.total > MAX_ARCHIVE_TOTAL_BYTES) {
    throw new ArchiveError(`Archive uncompressed size exceeds ${MAX_ARCHIVE_TOTAL_BYTES} bytes.`)
  }
}

/** Reject absolute paths, `..`, NULs, and Windows drive letters. */
export function safeArchivePath(name: string): string {
  if (name.includes('\0')) throw new ArchiveError('Archive entry path contains a NUL byte.')
  const posix = name.replace(/\\/g, '/')
  if (posix.startsWith('/') || /^[A-Za-z]:/.test(posix)) {
    throw new ArchiveError(`Archive entry has an absolute path: ${name}`)
  }
  const parts = posix.split('/').filter(part => part !== '' && part !== '.')
  if (parts.some(part => part === '..')) {
    throw new ArchiveError(`Archive entry escapes the extract directory: ${name}`)
  }
  if (parts.length === 0) throw new ArchiveError('Archive entry has an empty path.')
  return parts.join('/')
}

function writeEntry(dest: string, rel: string, data: Buffer, directory: boolean): void {
  const abs = join(dest, ...rel.split('/'))
  if (directory) {
    mkdirSync(abs, { recursive: true })
    return
  }
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, data)
}

function octal(buf: Buffer, start: number, length: number): number {
  const text = buf.subarray(start, start + length).toString('ascii').replace(/\0.*$/, '').trim()
  if (text === '') return 0
  if (!/^[0-7]+$/.test(text)) throw new ArchiveError('Tar header has a non-octal size or checksum field.')
  return parseInt(text, 8)
}

function tarString(buf: Buffer, start: number, length: number): string {
  const slice = buf.subarray(start, start + length)
  const end = slice.indexOf(0)
  return slice.subarray(0, end === -1 ? slice.length : end).toString('utf8')
}

function parsePax(data: Buffer): Record<string, string> {
  const out: Record<string, string> = {}
  let offset = 0
  const text = data.toString('utf8')
  while (offset < text.length) {
    const space = text.indexOf(' ', offset)
    if (space === -1) break
    const len = Number(text.slice(offset, space))
    if (!Number.isInteger(len) || len <= 0) break
    const record = text.slice(space + 1, offset + len).replace(/\n$/, '')
    const eq = record.indexOf('=')
    if (eq !== -1) out[record.slice(0, eq)] = record.slice(eq + 1)
    offset += len
  }
  return out
}

function gunzipCapped(archive: Buffer): Buffer {
  try {
    return gunzipSync(archive, { maxOutputLength: MAX_ARCHIVE_TOTAL_BYTES })
  } catch (err) {
    const code = (err as { code?: string }).code
    if (code === 'ERR_BUFFER_TOO_LARGE') {
      throw new ArchiveError(`Archive uncompressed size exceeds ${MAX_ARCHIVE_TOTAL_BYTES} bytes.`)
    }
    throw new ArchiveError(`Cannot decompress gzip archive: ${err instanceof Error ? err.message : String(err)}`)
  }
}

function extractTar(tar: Buffer, dest: string): void {
  const caps: Caps = { entries: 0, total: 0 }
  let offset = 0
  let pendingName: string | undefined
  let globalPax: Record<string, string> = {}

  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512)
    offset += 512
    if (header.every(b => b === 0)) break

    const size = octal(header, 124, 12)
    const type = String.fromCharCode(header[156] || 0)
    const padded = Math.ceil(size / 512) * 512
    if (offset + padded > tar.length) throw new ArchiveError('Tar archive is truncated.')
    const data = tar.subarray(offset, offset + size)
    offset += padded

    if (type === 'g') {
      globalPax = { ...globalPax, ...parsePax(data) }
      continue
    }
    if (type === 'x') {
      const pax = parsePax(data)
      if (pax.path) pendingName = pax.path
      continue
    }
    if (type === 'L') {
      pendingName = data.toString('utf8').replace(/\0.*$/, '')
      continue
    }
    if (type === 'K') throw new ArchiveError('Tar hard-link long names are not allowed.')

    const prefix = tarString(header, 345, 155)
    const base = tarString(header, 0, 100)
    const rawName = pendingName ?? globalPax.path ?? (prefix ? `${prefix}/${base}` : base)
    pendingName = undefined

    if (type === '1' || type === '2') {
      throw new ArchiveError(`Archive ${type === '2' ? 'symlink' : 'hard link'} entries are not allowed: ${rawName}`)
    }
    if (type === '3' || type === '4' || type === '6') {
      throw new ArchiveError(`Archive device or FIFO entries are not allowed: ${rawName}`)
    }

    const directory = type === '5' || rawName.endsWith('/')
    const rel = safeArchivePath(rawName.replace(/\/+$/, '') || rawName)
    if (directory) {
      bump(caps, 0, rel)
      writeEntry(dest, rel, Buffer.alloc(0), true)
      continue
    }
    if (type !== '0' && type !== '\0' && type !== '7' && type !== '') {
      throw new ArchiveError(`Unsupported tar entry type ${JSON.stringify(type)}: ${rawName}`)
    }
    bump(caps, data.length, rel)
    writeEntry(dest, rel, Buffer.from(data), false)
  }
}

function u16(buf: Buffer, offset: number): number {
  return buf.readUInt16LE(offset)
}

function u32(buf: Buffer, offset: number): number {
  return buf.readUInt32LE(offset)
}

function findEocd(buf: Buffer): number {
  const min = Math.max(0, buf.length - 22 - 0xffff)
  for (let i = buf.length - 22; i >= min; i--) {
    if (u32(buf, i) === 0x06054b50) return i
  }
  throw new ArchiveError('Zip archive is missing the end of central directory.')
}

function unixMode(external: number): number {
  return (external >>> 16) & 0xffff
}

function extractZip(zip: Buffer, dest: string): void {
  const caps: Caps = { entries: 0, total: 0 }
  const eocd = findEocd(zip)
  const count = u16(zip, eocd + 10)
  const cdSize = u32(zip, eocd + 12)
  const cdOffset = u32(zip, eocd + 16)
  if (cdOffset + cdSize > zip.length) throw new ArchiveError('Zip central directory is truncated.')
  if (count > MAX_ARCHIVE_ENTRIES) throw new ArchiveError(`Archive has more than ${MAX_ARCHIVE_ENTRIES} entries.`)

  let offset = cdOffset
  for (let i = 0; i < count; i++) {
    if (offset + 46 > zip.length || u32(zip, offset) !== 0x02014b50) {
      throw new ArchiveError('Zip central directory entry is invalid.')
    }
    const flags = u16(zip, offset + 8)
    const method = u16(zip, offset + 10)
    const compressed = u32(zip, offset + 20)
    const uncompressed = u32(zip, offset + 24)
    const nameLen = u16(zip, offset + 28)
    const extraLen = u16(zip, offset + 30)
    const commentLen = u16(zip, offset + 32)
    const external = u32(zip, offset + 38)
    const localOff = u32(zip, offset + 42)
    const name = zip.subarray(offset + 46, offset + 46 + nameLen).toString('utf8')
    offset += 46 + nameLen + extraLen + commentLen

    if (flags & 0x1) throw new ArchiveError(`Encrypted zip entries are not allowed: ${name}`)
    const mode = unixMode(external)
    const fileType = mode & 0o170000
    if (fileType === 0o120000) throw new ArchiveError(`Archive symlink entries are not allowed: ${name}`)
    if (fileType === 0o020000 || fileType === 0o060000 || fileType === 0o010000 || fileType === 0o140000) {
      throw new ArchiveError(`Archive device or FIFO entries are not allowed: ${name}`)
    }

    const directory = name.endsWith('/') || fileType === 0o040000
    const rel = safeArchivePath(name.replace(/\/+$/, '') || name)

    if (localOff + 30 > zip.length || u32(zip, localOff) !== 0x04034b50) {
      throw new ArchiveError(`Zip local header is invalid: ${name}`)
    }
    const localNameLen = u16(zip, localOff + 26)
    const localExtraLen = u16(zip, localOff + 28)
    const dataStart = localOff + 30 + localNameLen + localExtraLen
    if (dataStart + compressed > zip.length) throw new ArchiveError(`Zip entry is truncated: ${name}`)
    const payload = zip.subarray(dataStart, dataStart + compressed)

    if (directory) {
      bump(caps, 0, rel)
      writeEntry(dest, rel, Buffer.alloc(0), true)
      continue
    }

    let data: Buffer
    if (method === 0) data = Buffer.from(payload)
    else if (method === 8) {
      try {
        data = inflateRawSync(payload, { maxOutputLength: MAX_ARCHIVE_FILE_BYTES })
      } catch (err) {
        const code = (err as { code?: string }).code
        if (code === 'ERR_BUFFER_TOO_LARGE') {
          throw new ArchiveError(`${rel} is larger than ${MAX_ARCHIVE_FILE_BYTES} bytes.`)
        }
        throw new ArchiveError(`Cannot inflate zip entry ${rel}: ${err instanceof Error ? err.message : String(err)}`)
      }
    } else {
      throw new ArchiveError(`Unsupported zip compression method ${method}: ${name}`)
    }
    if (uncompressed !== 0 && data.length !== uncompressed && method === 0) {
      throw new ArchiveError(`Zip stored size mismatch: ${name}`)
    }
    bump(caps, data.length, rel)
    writeEntry(dest, rel, data, false)
  }
}

/** Extract a .tar.gz, .tgz, or .zip archive into `dest`. */
export function extractArchive(archive: Buffer, dest: string, filename: string): void {
  mkdirSync(dest, { recursive: true })
  const lower = filename.toLowerCase()
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) {
    extractTar(gunzipCapped(archive), dest)
    return
  }
  if (lower.endsWith('.zip') || lower.endsWith('.whl')) {
    extractZip(archive, dest)
    return
  }
  if (archive.length >= 2 && archive[0] === 0x1f && archive[1] === 0x8b) {
    extractTar(gunzipCapped(archive), dest)
    return
  }
  if (archive.length >= 4 && archive[0] === 0x50 && archive[1] === 0x4b) {
    extractZip(archive, dest)
    return
  }
  throw new ArchiveError(`Unsupported archive type: ${filename}`)
}
