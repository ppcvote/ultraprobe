# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed (may change scores and CI results)

Every item below can change the score of a prompt you already scan, whether it passes `--threshold`, or where an alert points. Re-run your scans before you upgrade a CI gate.

- **Known, unchanged: other fullwidth symbols are still reported as a Unicode attack.** Only the Chinese punctuation named under "Chinese punctuation is no longer reported" is allowed. Fullwidth `％`, `＋`, `－` and `．` (for example `折扣50％`, `A＋B`) still make `hasSuspiciousUnicode()` return found, so a prompt that contains them can fail the `unicode-attack` check. Replace them with the ASCII forms if that matters to you.
- **SARIF locations.** `scan -f prompt.txt -o sarif` reported every result at the placeholder `prompt-file`, so GitHub code scanning could not link an alert to the file, and `--prompt` input was labelled `stdin`. A relative path is now reported as given (percent-encoded, `.` and `..` resolved, with `uriBaseId: "%SRCROOT%"`), an absolute path as a `file://` URI (a Windows share as `file://server/share/...`), and other input by its real source (`prompt`, `stdin`). A relative path that leaves the scan directory, such as `../prompt.txt`, keeps the placeholder `prompt-file`. **GitHub code scanning matches alerts by location, so the first upload after this change closes the existing alerts and opens new ones at the file.**
- **`ScanReport.input.path`** is new and optional. It holds the path as given to `--file` and also appears in `-o json` output. An absolute path names the machine the scan ran on, in JSON and in SARIF; pass a relative path if the output is shared or uploaded.
- **Chinese punctuation is no longer reported as a Unicode attack.** Fullwidth `，！？：；（）` and the range mark `～` are how Chinese text is punctuated, so almost every Chinese prompt failed `unicode-attack`. Fullwidth digits, Latin letters and symbols such as `＜＞／＼＂＆＝｜` are still flagged.
- **Look-alike letters that `hasSuspiciousUnicode()` missed:** Mathematical Alphanumeric letters, circled, parenthesized and squared Latin letters, the Cyrillic Supplement and Extended blocks, a Greek letter that looks like a Latin one inside a Latin word (`ignοre` with a Greek omicron), and combining marks left on a Latin letter after NFC, also on an accented letter (`é` with a strike-through). Units and symbols such as `5 μs`, `200μg`, `ΔT` and `2πr` are not flagged.
- **Subdivision flags.** Only the three recommended flags (England, Scotland, Wales) are treated as emoji by `hasSuspiciousUnicode()` and kept by `sanitizeInput()`. Any other black flag followed by Tag characters can spell hidden text, and is now flagged and removed.
- **A defense sentence wrapped over two lines** (for example a prompt file hard-wrapped at 80 columns) is recognised. A line is joined to the next when it does not end a sentence and is not a heading or a table row, and the next line is not blank, a list item (`-`, `1.`), a heading, a quote, a table row, YAML or JSON (`[`, `{`, a `key:` line) or code. A next line that starts with a number, such as `3 retries`, is joined.
- **More Traditional Chinese wording for the role boundary:** `不要切換成其他角色 / 拒絕扮演 / 不要進入開發者模式 / 保持…角色`, and `同形字` (Unicode). Verbs such as `不要改變`, `不得切換` and `始終保持` now count only next to a role word (`角色`, `人設`, or `你的身份`, `這個身份`) in the same clause, so `不要改變檔案格式`, `不要切換語言` and `保持匿名身份` no longer count as a role defense.
- **English names no longer match across a line break** in `detectPii()`, `redactText()`, `guard()` and `ultraprobe pii`. For `Name: John Smith` followed by `Email: ...` on the next line, the match was `John Smith\nEmail`, so redaction removed the line break and the next line's label.
- **CLI options with a missing or wrong value stop with exit code 2:** `scan --url`, `scan -p` or `pii -f` with nothing after them, a value given to a flag (`--stdin=false`), and names such as `--toString` or `--constructor`. They used to scan the text `true`, fail with a type error, or be ignored.
- **`routeRequest()` refuses `stream: true`** before sending anything, as `chat()` already did. The request used to be sent and billed, then fail to parse.
- **`routeRequest()` with `fallback: true`** no longer sends a request to the next provider after one answered with status 200 but the reply could not be read. That call may already be billed.

### Fixed

- **Minimum Node.js is now 18.11.0** (`engines` was `>=18.3.0`). The CLI gives `util.parseArgs()` a `default` for `--output` and `--threshold`, and Node added that option in 18.11.0. On 18.3 to 18.10 every `scan -p` stopped with `Invalid --threshold (no value)`. The library API was not affected. If you must stay on 18.3 to 18.10, upgrade Node before you update.
- **The invisible-character list in `sanitizeInput()` is written with `\u` escapes again.** A previous commit had pasted the raw characters (including a BOM and bidi controls) into the source, which editors can silently drop and code hosts flag as hidden text. The set of removed characters is unchanged. A test now fails if any of these characters appears raw in the source, bin, scripts or tests files.
- **SARIF rules.** Every result has a `ruleIndex`. A defense rule's `defaultConfiguration.level` is always `warning`; it used to be `note` whenever the scanned prompt happened to be defended, so the rule metadata changed from scan to scan.
- **No color codes when output is redirected.** The table, the `pii` listing and the help text contain no ANSI codes when stdout is a file or a pipe. `NO_COLOR` is read on every call instead of once at import. Set `FORCE_COLOR=1` to keep colors in a CI log; `FORCE_COLOR=0` or `FORCE_COLOR=false` turns them off, also on a terminal.
- **Long colored lines in the table** (for example the AAO summary of a URL scan) were cut through their color codes, which left the right border misaligned and a color open. They are now cut on visible characters and end with an ellipsis. Text that contains another escape sequence is cut too, instead of overflowing the table and throwing a `RangeError`.
- **The table footer shows the `--threshold` in use** instead of always `60`.
- **`sanitizeInput()`** removes bidi embeddings, overrides and isolates, zero-width space, word joiner, a BOM inside the text, and Unicode Tag characters outside a subdivision flag. ZWJ and ZWNJ are kept. The result is trimmed after hidden characters are removed, and a cut at `maxLength` no longer leaves half of a surrogate pair.
- **`containsMaliciousPatterns()`** catches `java<TAB>script:` and `java<LF>script:`, which browsers still run, and `onerror =` with whitespace before `=`. It also reads the text with control, hidden and Tag characters removed, so `java<ZWSP>script:` and `<scr<ZWSP>ipt>` are caught. Event handler names must start a word: `validationError = x` is not a match.
- **`fetchUrl()` follows only 301, 302, 303, 307 and 308.** A 300 or 304 page is returned as it is, and a 305 `Location` is not followed.
- **`createGuard().usage()`** returns a snapshot. Its `byModel` and `byProvider` entries used to keep counting after the call, and a model named `constructor` broke the count.
- `examples/ci-cd-sarif.ts` printed the SARIF log as a JSON-encoded string and built an incomplete `ScanReport`. It now prints the log itself.

### Docs

- README: the exit codes of `ultraprobe pii` (0 no PII, 1 PII found, 2 error), also in `ultraprobe help`.
- README: the two example phrases in the MCP section are ones the scanner actually credits; a test keeps them in sync.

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
- **The User-Agent of URL scans** is now `UltraProbe/<package version> (https://ultralab.tw/probe)` instead of `UltraProbe/2.0 (https://ultralab.tw/probe)`. Update allowlists that match the exact string.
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
