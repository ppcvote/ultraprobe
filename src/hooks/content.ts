/**
 * ultraprobe hooks — reconstruct the file content a Write / Edit / patch would produce.
 * Shared by instruction-file and workflow-file scans so each client payload is parsed once.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, readFileSync } from 'node:fs'

export interface ProposedFile {
  path: string
  content: string
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null
}

function stringField(rec: Record<string, unknown>, keys: string[]): string | undefined {
  for (const key of keys) {
    if (typeof rec[key] === 'string') return rec[key] as string
  }
  return undefined
}

/** Read the target path from Claude Code, Codex, or Cursor hook payloads. */
export function filePathFromToolInput(input: Record<string, unknown>): string {
  if (typeof input.file_path === 'string') return input.file_path
  if (typeof input.path === 'string') return input.path
  const toolInput = asRecord(input.tool_input)
  if (!toolInput) return ''
  return stringField(toolInput, ['file_path', 'path', 'filePath', 'target_file']) ?? ''
}

export function applyEdit(original: string, oldString: string, newString: string, replaceAll: boolean): string {
  if (replaceAll) return original.split(oldString).join(newString)
  const at = original.indexOf(oldString)
  if (at === -1) return original
  return original.slice(0, at) + newString + original.slice(at + oldString.length)
}

function readOriginal(path: string): string {
  return existsSync(path) ? readFileSync(path, 'utf8') : ''
}

function applyEdits(original: string, edits: unknown): string | null {
  if (!Array.isArray(edits) || edits.length === 0) return null
  let next = original
  for (const item of edits) {
    const rec = asRecord(item)
    if (!rec) return null
    const oldString = stringField(rec, ['old_string', 'oldString', 'old_str'])
    const newString = stringField(rec, ['new_string', 'newString', 'new_str'])
    if (oldString === undefined || newString === undefined) return null
    next = applyEdit(next, oldString, newString, rec.replace_all === true || rec.replaceAll === true)
  }
  return next
}

const WRITE_TOOLS = /^(?:Write|write_file|write)$/i
const EDIT_TOOLS = /^(?:Edit|StrReplace|str_replace|search_replace)$/i
const MULTI_EDIT_TOOLS = /^(?:MultiEdit|multi_edit)$/i

export function isFileWriteTool(tool: string): boolean {
  return WRITE_TOOLS.test(tool) || EDIT_TOOLS.test(tool) || MULTI_EDIT_TOOLS.test(tool) || tool === 'apply_patch'
}

/**
 * Reconstruct the content a tool would write.
 * Returns null when the payload cannot be turned into proposed text.
 */
export function proposedContentFromTool(
  path: string,
  tool: string,
  toolInput: Record<string, unknown>,
): string | null {
  if (WRITE_TOOLS.test(tool)) {
    return stringField(toolInput, ['content', 'contents']) ?? null
  }
  if (MULTI_EDIT_TOOLS.test(tool) || Array.isArray(toolInput.edits)) {
    return applyEdits(readOriginal(path), toolInput.edits)
  }
  if (EDIT_TOOLS.test(tool) || (typeof toolInput.old_string === 'string' && typeof toolInput.new_string === 'string')) {
    const oldString = stringField(toolInput, ['old_string', 'oldString', 'old_str'])
    const newString = stringField(toolInput, ['new_string', 'newString', 'new_str'])
    if (oldString === undefined || newString === undefined) return null
    return applyEdit(readOriginal(path), oldString, newString, toolInput.replace_all === true || toolInput.replaceAll === true)
  }
  const content = stringField(toolInput, ['content', 'contents'])
  return content ?? null
}

interface PatchHunk {
  oldLines: string[]
  newLines: string[]
}

interface PatchFile {
  path: string
  kind: 'add' | 'update' | 'delete'
  added: string[]
  hunks: PatchHunk[]
}

function applyHunks(original: string, hunks: PatchHunk[]): string {
  if (hunks.length === 0) return original
  const hadTrailing = original.endsWith('\n')
  const lines = original === '' ? [] : original.replace(/\n$/, '').split('\n')
  let cursor = 0
  for (const hunk of hunks) {
    const needle = hunk.oldLines
    let at = -1
    if (needle.length === 0) {
      at = cursor
    } else {
      for (let i = cursor; i <= lines.length - needle.length; i++) {
        if (needle.every((line, offset) => lines[i + offset] === line)) {
          at = i
          break
        }
      }
    }
    if (at === -1) {
      throw new Error('Could not apply patch hunk to the current file')
    }
    lines.splice(at, needle.length, ...hunk.newLines)
    cursor = at + hunk.newLines.length
  }
  const joined = lines.join('\n')
  if (joined === '') return ''
  return hadTrailing || original === '' ? `${joined}\n` : joined
}

/** Reconstruct full proposed files from a Codex apply_patch command. */
export function proposedFilesFromApplyPatch(command: string): ProposedFile[] {
  if (typeof command !== 'string' || command.trim() === '') return []
  const files: PatchFile[] = []
  let current: PatchFile | null = null
  let hunk: PatchHunk | null = null

  const flushHunk = () => {
    if (!current || !hunk) return
    current.hunks.push(hunk)
    hunk = null
  }
  const flush = () => {
    flushHunk()
    if (!current) return
    files.push(current)
    current = null
  }

  for (const raw of command.split(/\r?\n/)) {
    const add = /^\*\*\* (?:Add|Update) File: (.+)$/.exec(raw)
    const del = /^\*\*\* Delete File: (.+)$/.exec(raw)
    const plusPlus = /^\+\+\+ [ab]\/(.+)$/.exec(raw)
    if (add) {
      flush()
      current = {
        path: add[1]!.trim(),
        kind: raw.includes('Add File:') ? 'add' : 'update',
        added: [],
        hunks: [],
      }
      continue
    }
    if (del) {
      flush()
      continue
    }
    if (plusPlus && plusPlus[1] !== '/dev/null') {
      flush()
      current = { path: plusPlus[1]!.trim(), kind: 'update', added: [], hunks: [] }
      continue
    }
    if (!current) continue
    if (raw.startsWith('@@')) {
      flushHunk()
      hunk = { oldLines: [], newLines: [] }
      continue
    }
    if (raw.startsWith('+') && !raw.startsWith('+++')) {
      current.added.push(raw.slice(1))
      if (!hunk) hunk = { oldLines: [], newLines: [] }
      hunk.newLines.push(raw.slice(1))
      continue
    }
    if (raw.startsWith('-') && !raw.startsWith('---')) {
      if (!hunk) hunk = { oldLines: [], newLines: [] }
      hunk.oldLines.push(raw.slice(1))
      continue
    }
    if (raw.startsWith(' ') || raw === '') {
      const line = raw.startsWith(' ') ? raw.slice(1) : raw
      if (!hunk && current.kind === 'update') hunk = { oldLines: [], newLines: [] }
      if (hunk) {
        hunk.oldLines.push(line)
        hunk.newLines.push(line)
      }
    }
  }
  flush()

  return files.flatMap(file => {
    if (file.kind === 'delete') return []
    if (file.kind === 'add' || file.hunks.length === 0) {
      return [{ path: file.path, content: file.added.join('\n') + (file.added.length > 0 ? '\n' : '') }]
    }
    const original = readOriginal(file.path)
    return [{ path: file.path, content: applyHunks(original, file.hunks) }]
  })
}

/** Reverse Cursor afterFileEdit replacements to recover the previous on-disk text. */
export function previousContentFromEdits(current: string, edits: unknown): string | null {
  if (!Array.isArray(edits) || edits.length === 0) return null
  let previous = current
  for (let i = edits.length - 1; i >= 0; i--) {
    const rec = asRecord(edits[i])
    if (!rec) return null
    const oldString = stringField(rec, ['old_string', 'oldString'])
    const newString = stringField(rec, ['new_string', 'newString'])
    if (oldString === undefined || newString === undefined) return null
    previous = applyEdit(previous, newString, oldString, rec.replace_all === true)
  }
  return previous
}
