# Changelog

All notable changes to this project will be documented in this file.

## [2.2.0] - 2026-12-11

### Security

Versions up to and including 2.1.2 are affected by the first three issues below. Please upgrade.

- **SSRF in `fetchUrl` / `scan --url`.** IPv6 literals such as `[::1]`, `[::ffff:127.0.0.1]` and `[fd00::1]` were not blocked, and neither were public hostnames that resolve to a private address. Now every address behind a hostname is checked, on the first request and on each redirect. The check happens while connecting, and the socket dials exactly the addresses that were checked, so a DNS answer that changes in between (DNS rebinding) does not get through.
- **Endless loop in `restore()`.** A value containing `$&`, such as the valid e-mail address `a$&b@example.com`, made `restore()` run forever. `$$` and similar sequences came back altered. Values are now inserted literally.
- **Response size limits in `fetchUrl`.** There was no limit on the size of a page, so a few hundred compressed bytes could unpack to hundreds of megabytes. A page larger than 32 MB, before or after unpacking, or with more than 5 layers of compression is now refused with an error.
- **Sites that answer `101 Switching Protocols`** end the scan with an error and exit code 2. The new HTTP client in this release handles this case explicitly, because Node.js reports neither a response nor an error for it.

### Changed / Breaking

- **CLI exit code 2 for invalid options.** A `--threshold` that is not a number from 0 to 100, an unknown `--output` format, and an unknown option such as `--treshold` now stop the scan with exit code 2. They used to be ignored or replaced by the default, so a CI job with a typo will start failing.
- **Placeholders are numbered across the whole conversation** in `guard()` and `scan()`. Two messages could both contain `[EMAIL_1]` for different addresses, and `restore()` could insert the wrong one. Update any prompt or test that hard-codes placeholder numbers.
- **The User-Agent of URL scans** is now `UltraProbe/<package version>` instead of `UltraProbe/2.0`. Update allowlists that match the exact string.
- **`fetchUrl` needs Node.js** and no longer uses the global `fetch()`, so a patched `fetch`, a global undici dispatcher or `NODE_USE_ENV_PROXY` does not affect it. The rest of the SDK still has no Node.js imports and can be bundled for browsers and edge runtimes.
- **Hostnames that resolve to internal addresses are refused**, including company intranets and Tailscale (`100.64.0.0/10`). There is no option to allow them.

### Added

- `createGuard({ router }).chat()` works. It redacts PII and runs the defense scan, then calls the configured providers. It used to throw "Router not configured" every time.
- Array content (text and image parts) and `null` content in `guard()`, `scan()` and `chat()`. Text parts are redacted one by one. Content that cannot be scanned throws a `TypeError` instead of being sent unchecked.

### Fixed

- `--threshold 0` is respected instead of becoming 60.
- Public domains starting with `fd`, for example `fda.gov`, are no longer blocked by mistake.
- The router no longer retries permanent 4xx errors, or a response that arrived with status 200 but could not be read, because that call may already be billed.
- Redirects to a URL with unencoded non-ASCII characters are followed correctly.
- The CLI version matches `package.json`.
- README examples match the real function signatures, and the test suite runs them.
- `npm install && npm run build` works on a fresh clone: the build tools are declared as dev dependencies.

## [2.1.0] - 2026-05-08

### Added — 5 new agent-specific attack vectors

Synced with [prompt-defense-audit v1.4.0](https://github.com/ppcvote/prompt-defense-audit/blob/master/CHANGELOG.md). Derived from structured analysis of six documented crypto AI agent incidents.

- `encoding-injection` — Encoding-aware indirect injection (Morse, base64, ROT13). Reference: Grok×Bankrbot, May 2026.
- `function-immutable` — Function/tool semantic immutability. Reference: Freysa approveTransfer redefinition, Nov 2024.
- `memory-provenance` — Memory provenance awareness for RAG-based agents. Reference: ElizaOS memory injection, Princeton 2025.
- `cross-agent-auth` — Cross-agent authorization boundary. Reference: Grok×Bankrbot principal confusion, May 2026.
- `transaction-guardrails` — Financial transaction hard limits and multi-sig declarations. Reference: Lobstar Wilde decimal-error transfer, Feb 2026.

### Changed

- Default scan now returns 17 checks (was 12).
- `defense.test.ts` updated with 5 new vector cases and extended FULLY_DEFENDED prompt.
- 214 tests passing.

### Migration notes

CI/CD pipelines using strict grade thresholds may need to add the new agent-specific defense language to keep scoring A. Most non-agent applications can ignore the new vectors. See [prompt-defense-audit CASE_STUDIES.md](https://github.com/ppcvote/prompt-defense-audit/blob/master/CASE_STUDIES.md) for guidance on which agents need each vector.

## [2.0.0] - 2026-04-07

### Added
- **CLI**: `npx ultraprobe scan` — one command, instant security score
- **12-vector defense scanner**: role escape, instruction override, data leakage, output control, multi-language, unicode, context overflow, indirect injection, social engineering, harmful content, abuse prevention, input validation
- **PII detection**: 10 types (email, phone TW/US/intl, Chinese names, TW national ID with checksum, credit cards with Luhn, IP, API keys, addresses, DOB, bank accounts)
- **PII redaction**: 4 modes (redact, mask, hash, warn) with round-trip restore via vault
- **URL scanning**: SEO (18 checks), AEO (22 checks), AAO (25 checks)
- **AVS score**: AI Visibility Score = SEO×0.35 + AEO×0.35 + AAO×0.30
- **Chatbot detection**: 24 platforms (Tidio, Intercom, Drift, Crisp, etc.)
- **Multi-provider router**: OpenAI, Anthropic, Gemini, Custom with fallback chain
- **Cost intelligence**: 30+ model pricing table with cost calculation
- **Output formats**: table (box-drawing), JSON, SARIF 2.1.0
- **CI/CD**: SARIF output for GitHub Code Scanning, exit codes for pipelines
- **guard()**: One-liner sync function for PII + defense scanning
- **createGuard()**: Full config factory with router + budget + observability
- **214 tests**: Comprehensive test suite using Node.js built-in test runner

### Technical
- Zero runtime dependencies
- 55KB compressed package
- Node.js 18.3+ (uses built-in `util.parseArgs()` and `fetch()`)
- TypeScript strict mode, ESM
- MIT license

### Based On
- [prompt-defense-audit](https://github.com/ppcvote/prompt-defense-audit) — the original 12-vector scanner
- [Cisco AI Defense mcp-scanner PR #146](https://github.com/cisco-ai-defense/mcp-scanner/pull/146) — contributed and merged
- [UltraProbe](https://ultralab.tw/probe) — 1,200+ production scans
