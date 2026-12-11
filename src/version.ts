/**
 * ultraprobe — Version, read from package.json so it can never drift
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { createRequire } from 'node:module'

function readVersion(): string {
  try {
    // '../package.json' is right from both src/ and dist/.
    return (createRequire(import.meta.url)('../package.json') as { version: string }).version
  } catch {
    // A bundler that inlines this module leaves package.json behind. Importing
    // the SDK must not throw because of a version string.
    return 'unknown'
  }
}

export const VERSION = readVersion()

export const USER_AGENT = `UltraProbe/${VERSION} (https://ultralab.tw/probe)`
