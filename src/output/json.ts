/**
 * ultraprobe — JSON Output Formatter
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { ScanReport } from '../types.js'

export function formatJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2)
}
