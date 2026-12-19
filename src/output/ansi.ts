/**
 * ultraprobe — Minimal ANSI utility
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

const ESC = '\x1b['
const RESET = `${ESC}0m`

/**
 * Colors are on for a terminal and off when stdout is a file or a pipe.
 * NO_COLOR (any non-empty value, https://no-color.org) always turns them off.
 * FORCE_COLOR turns them on for a pipe, e.g. a CI log; "0" and "false" turn them off,
 * even on a terminal. An empty FORCE_COLOR is ignored.
 * Read on every call, so the environment may change after this module is loaded.
 */
export function colorEnabled(): boolean {
  const env = process.env
  if (env.NO_COLOR) return false
  if (env.FORCE_COLOR) return !['0', 'false'].includes(env.FORCE_COLOR.trim().toLowerCase())
  return process.stdout?.isTTY === true
}

const style = (code: string) => (s: string) => colorEnabled() ? `${ESC}${code}m${s}${RESET}` : s

export const bold   = style('1')
export const red    = style('31')
export const green  = style('32')
export const yellow = style('33')
export const blue   = style('34')
export const dim    = style('2')
export const cyan   = style('36')

const ANSI = /\x1b\[[0-9;]*m/g
const ANSI_TOKEN = /^\x1b\[[0-9;]*m$/

/** `s` without color codes. */
export const stripAnsi = (s: string) => s.replace(ANSI, '')

/**
 * Cuts `s` to at most `max` visible characters, ending with "\u2026" when it was cut.
 * Color codes are never split, and a reset is added if a color was still open.
 * Any other escape sequence counts as visible text. `max` of 0 or less gives "".
 */
export function truncateVisible(s: string, max: number): string {
  if (max <= 0) return ''
  if (stripAnsi(s).length <= max) return s
  let out = ''
  let visible = 0
  let open = false
  for (const part of s.split(/(\x1b\[[0-9;]*m)/)) {
    if (ANSI_TOKEN.test(part)) {
      out += part
      open = part !== RESET
      continue
    }
    for (const ch of part) {
      if (visible + ch.length > max - 1) return out + '\u2026' + (open ? RESET : '')
      out += ch
      visible += ch.length
    }
  }
  return out
}
