/**
 * ultraprobe — redact monitor snapshot excerpts
 * Snapshots are uploaded as baselines. Store a short redacted excerpt, not raw secrets or PII.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { detectPii, redactText } from '../core/pii.js'
import { redactSecrets } from '../supply/rules.js'

const MAX_EXCERPT = 200

/** Redact secrets and PII, then clip the excerpt stored on a finding. */
export function redactExcerpt(text: string): string {
  const secrets = redactSecrets(text)
  // Name heuristics match ordinary prose such as "Detects Traditional Chinese".
  // Snapshot excerpts redact identifiers and credentials, not those name guesses.
  const matches = detectPii(secrets, {
    types: ['email', 'phone', 'api_key', 'credit_card', 'national_id', 'ip_address', 'address', 'date_of_birth', 'bank_account'],
  })
  const cleaned = matches.length === 0 ? secrets : redactText(secrets, matches, 'redact').cleaned
  const flat = cleaned.replace(/\s+/g, ' ').trim()
  return flat.length > MAX_EXCERPT ? `${flat.slice(0, MAX_EXCERPT - 3)}...` : flat
}
