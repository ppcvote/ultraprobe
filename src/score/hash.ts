/**
 * ultraprobe — SHA-256 of score inputs (Node built-in crypto)
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { createHash } from 'node:crypto'

export function sha256Hex(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex')
}

/** Canonical hash of several input hashes, independent of argument order. */
export function hashInputs(hashes: string[]): string {
  return sha256Hex([...hashes].sort().join('\n'))
}
