/**
 * ultraprobe — MCP config hygiene checks.
 * Reports key names and files only. Secret values are never copied into findings.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { homedir } from 'node:os'
import { resolve } from 'node:path'
import type { McpServerEntry } from './mcp-config-parse.js'
import type { SupplyFinding } from './types.js'

const SECRET_KEY = /(?:api[_-]?key|access[_-]?token|auth(?:orization)?|secret|password|passwd|credential|private[_-]?key|client[_-]?secret|bearer)/i
const SECRET_VALUE = [
  /\bnpm_[A-Za-z0-9_-]{8,}\b/,
  /\bglpat-[A-Za-z0-9_-]{8,}\b/,
  /\bxox[bpar]-[A-Za-z0-9-]{8,}\b/,
  /\bAIza[A-Za-z0-9_-]{8,}\b/,
  /\bsk-ant-[A-Za-z0-9_-]{8,}\b/,
  /\bsk-[A-Za-z0-9_-]{8,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{8,}\b/,
  /\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{8,}\b/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
]
const PLACEHOLDER = /^(?:your[-_ ].*|example.*|changeme|placeholder|redacted|todo|xxx+|\*+|<.*>|\$\{.+\}|\$[A-Za-z_][A-Za-z0-9_]*)$/i
const INTERPOLATION = /^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[^%]+%)$/
const SECRET_ARG = /^(?:--?(?:api[_-]?key|token|secret|password|passwd|auth|authorization)|-(?:k|t))$/i

export interface HygieneContext {
  itemId: string
  file: string
  line: number
  homedir?: string
}

function finding(
  ctx: HygieneContext,
  ruleId: string,
  severity: SupplyFinding['severity'],
  title: SupplyFinding['title'],
  description: SupplyFinding['description'],
  snippet: string,
): SupplyFinding {
  return {
    ruleId,
    severity,
    source: 'ultraprobe',
    title,
    description,
    evidence: { file: ctx.file, line: ctx.line, snippet },
    itemId: ctx.itemId,
  }
}

function isInterpolation(value: string): boolean {
  const trimmed = value.trim()
  if (INTERPOLATION.test(trimmed)) return true
  if (/\$\{[^}]+\}/.test(trimmed) && !looksLikeSecretValue(trimmed.replace(/\$\{[^}]+\}/g, ''))) {
    const without = trimmed.replace(/Bearer\s+/i, '').trim()
    return INTERPOLATION.test(without) || /^Bearer\s+\$\{[^}]+\}$/i.test(trimmed)
  }
  return false
}

function looksLikeSecretValue(value: string): boolean {
  return SECRET_VALUE.some(pattern => pattern.test(value))
}

function isPlaintextSecret(key: string, value: string): boolean {
  const trimmed = value.trim()
  if (trimmed === '') return false
  if (isInterpolation(trimmed)) return false
  if (PLACEHOLDER.test(trimmed)) return false
  if (looksLikeSecretValue(trimmed)) return true
  if (SECRET_KEY.test(key) && trimmed.length >= 8) return true
  return false
}

function normalizeFsPath(value: string): string {
  return value.replace(/\\/g, '/').replace(/\/+$/, '') || (value.startsWith('/') ? '/' : value)
}

function isFilesystemRoot(value: string): boolean {
  const trimmed = value.trim()
  if (trimmed === '/' || trimmed === '\\') return true
  if (/^[A-Za-z]:[\\/]?$/.test(trimmed)) return true
  return false
}

function isHomeRoot(value: string, home: string): boolean {
  const trimmed = value.trim()
  if (trimmed === '~' || trimmed === '~/' || trimmed === '~\\') return true
  if (/^(?:\$HOME|\$\{HOME\}|\$\{userHome\}|%USERPROFILE%|%HOMEPATH%)$/i.test(trimmed)) return true
  const homeNorm = normalizeFsPath(resolve(home))
  try {
    const expanded = trimmed === '~' ? home : trimmed
    if (normalizeFsPath(resolve(expanded)) === homeNorm) return true
  } catch {
    // Keep going with pattern checks.
  }
  const norm = normalizeFsPath(trimmed)
  if (/^\/(?:Users|home)\/[^/]+$/i.test(norm)) return true
  if (/^[A-Za-z]:\/Users\/[^/]+$/i.test(norm)) return true
  return false
}

function checkMap(
  ctx: HygieneContext,
  prefix: string,
  map: Record<string, string>,
  findings: SupplyFinding[],
): void {
  for (const [key, value] of Object.entries(map)) {
    if (!isPlaintextSecret(key, value)) continue
    findings.push(finding(
      ctx,
      'supply-mcp-plaintext-secret',
      'high',
      { en: 'Plaintext secret in MCP config', zhTW: 'MCP 設定含有明文密鑰' },
      {
        en: 'An MCP server entry stores a credential-shaped value in the config file. The report names the key and file only.',
        zhTW: 'MCP 伺服器項目把像憑證的值寫在設定檔裡。報告只寫出鍵名與檔案，不寫出值。',
      },
      `${prefix}.${key} in ${ctx.file}`,
    ))
  }
}

function checkArgs(ctx: HygieneContext, args: string[], findings: SupplyFinding[], home: string): void {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    const eq = arg.indexOf('=')
    if (eq > 0 && arg.startsWith('-')) {
      const key = arg.slice(0, eq)
      const value = arg.slice(eq + 1)
      if (isPlaintextSecret(key, value)) {
        findings.push(finding(
          ctx,
          'supply-mcp-plaintext-secret',
          'high',
          { en: 'Plaintext secret in MCP config', zhTW: 'MCP 設定含有明文密鑰' },
          {
            en: 'An MCP server argument stores a credential-shaped value. The report names the key and file only.',
            zhTW: 'MCP 伺服器參數含有像憑證的值。報告只寫出鍵名與檔案，不寫出值。',
          },
          `args ${key} in ${ctx.file}`,
        ))
      }
    } else if (SECRET_ARG.test(arg) && args[i + 1] && isPlaintextSecret(arg, args[i + 1])) {
      findings.push(finding(
        ctx,
        'supply-mcp-plaintext-secret',
        'high',
        { en: 'Plaintext secret in MCP config', zhTW: 'MCP 設定含有明文密鑰' },
        {
          en: 'An MCP server argument stores a credential-shaped value. The report names the key and file only.',
          zhTW: 'MCP 伺服器參數含有像憑證的值。報告只寫出鍵名與檔案，不寫出值。',
        },
        `args ${arg} in ${ctx.file}`,
      ))
      i++
    } else if (looksLikeSecretValue(arg) && !isInterpolation(arg)) {
      findings.push(finding(
        ctx,
        'supply-mcp-plaintext-secret',
        'high',
        { en: 'Plaintext secret in MCP config', zhTW: 'MCP 設定含有明文密鑰' },
        {
          en: 'An MCP server argument looks like an API key or token. The report names the file only.',
          zhTW: 'MCP 伺服器參數看起來像 API 金鑰或權杖。報告只寫出檔案，不寫出值。',
        },
        `args token-shaped value in ${ctx.file}`,
      ))
    }

    if (isFilesystemRoot(arg) || isHomeRoot(arg, home)) {
      findings.push(finding(
        ctx,
        'supply-mcp-broad-root',
        'high',
        { en: 'MCP server granted a broad filesystem root', zhTW: 'MCP 伺服器取得過寬的檔案系統根目錄' },
        {
          en: 'A server argument is / or a home directory. That grants a wide filesystem view.',
          zhTW: '伺服器參數是 / 或家目錄，等於開放很大的檔案系統範圍。',
        },
        `args broad root in ${ctx.file}`,
      ))
    }
  }
}

export function hygieneFindings(
  entry: McpServerEntry,
  ctx: HygieneContext,
  resolved?: { unpinned?: boolean; spec?: string },
): SupplyFinding[] {
  const findings: SupplyFinding[] = []
  const home = ctx.homedir ?? homedir()
  checkMap(ctx, 'env', entry.env, findings)
  checkMap(ctx, 'headers', entry.headers, findings)
  checkArgs(ctx, entry.args, findings, home)
  if (entry.command && (isFilesystemRoot(entry.command) || isHomeRoot(entry.command, home))) {
    findings.push(finding(
      ctx,
      'supply-mcp-broad-root',
      'high',
      { en: 'MCP server granted a broad filesystem root', zhTW: 'MCP 伺服器取得過寬的檔案系統根目錄' },
      {
        en: 'A server command path is / or a home directory. That grants a wide filesystem view.',
        zhTW: '伺服器指令路徑是 / 或家目錄，等於開放很大的檔案系統範圍。',
      },
      `command broad root in ${ctx.file}`,
    ))
  }
  if (resolved?.unpinned) {
    findings.push(finding(
      ctx,
      'supply-mcp-unpinned-package',
      'medium',
      { en: 'MCP package version is not pinned', zhTW: 'MCP 套件版本未釘選' },
      {
        en: 'The server starts a package with no version or a floating tag such as @latest.',
        zhTW: '伺服器啟動的套件沒有版本，或使用 @latest 這類浮動標籤。',
      },
      `${resolved.spec ?? entry.name} unpinned in ${ctx.file}`,
    ))
  }
  return findings
}

/** True when a path is too broad to walk during an offline scan. */
export function isBroadScanRoot(path: string, home = homedir()): boolean {
  return isFilesystemRoot(path) || isHomeRoot(path, home)
}
