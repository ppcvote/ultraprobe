/**
 * ultraprobe — Input Sanitization
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

export function sanitizeInput(input: string, maxLength = 10000): string {
  let clean = input.trim().slice(0, maxLength)
  // Remove control characters (keep newline, tab)
  clean = clean.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
  // Unicode normalization (prevents homograph attacks)
  clean = clean.normalize('NFC')
  return clean
}

export function containsMaliciousPatterns(input: string): boolean {
  const patterns = [
    /<script/i,
    /javascript:/i,
    /on(?:load|error|click|mouseover|focus)=/i,
    /eval\s*\(/i,
    /import\s*\(/i,
    /__proto__/i,
    /constructor\s*\[/i,
  ]
  return patterns.some(p => p.test(input))
}
