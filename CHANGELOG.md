# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Security

- `fetchUrl` / `scan --url`: the SSRF guard now covers IPv6 literals (`[::1]`, `[::ffff:127.0.0.1]`, `[fd00::1]`, ...), resolves hostnames and checks every address they point to, and repeats this on each redirect. Public domains starting with `fd` (for example `fda.gov`) are no longer blocked by mistake.

### Fixed

- `createGuard({ router }).chat()` now calls the configured providers, after PII redaction and the defense scan. It used to throw "Router not configured" every time.
- `guard()` / `scan()`: placeholders are numbered across all messages. Two messages could both contain `[EMAIL_1]` for different addresses, and `restore()` could insert the wrong one.
- Router: permanent 4xx errors (bad request, bad key, no access, unknown model) are no longer retried.
- CLI: `--threshold 0` is respected instead of becoming 60. An invalid `--threshold` or `--output` value now exits with code 2.
- The CLI version and the scanner's User-Agent are read from `package.json`.
- README examples match the real function signatures, and the test suite runs them.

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
