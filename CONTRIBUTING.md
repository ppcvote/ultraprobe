# Contributing to ultraprobe

Thanks for your interest in contributing! Here's how to get started.

## Development Setup

```bash
git clone https://github.com/ppcvote/ultraprobe.git
cd ultraprobe
npm ci        # lockfile install of dev tools: TypeScript, tsx, esbuild
npm run build # TypeScript → dist/
npm test      # starts the CLI repeatedly, so allow ~30 seconds
```

GitHub Actions runs the same install, build, typecheck, and test steps on Node.js 22, 24, and 26 for every push and pull request, and repeats build plus the same tests on Windows with Node.js 22. The Windows job also reruns the tests with symlink creation denied, matching a non-admin desktop. See `.github/workflows/ci.yml`.

## Architecture

```
src/
├── core/           # Zero-dep, sync, <5ms
│   ├── defense.ts  # 28-vector prompt defense scanner
│   ├── plain-wording.ts  # everyday wording of the same rules
│   ├── pii.ts      # PII detection, redaction, restore
│   ├── guard.ts    # guard() + createGuard() orchestrator
│   └── sanitize.ts # Input sanitization
├── web/            # URL scanning (async)
│   ├── fetch.ts    # fetchUrl(): redirects and timeout
│   ├── request.ts  # One GET that can only reach public addresses
│   ├── ssrf.ts     # Blocked hosts and address ranges
│   ├── seo.ts      # SEO scanner (18 checks)
│   ├── aeo.ts      # AEO scanner (19 checks)
│   ├── aao.ts      # AAO scanner (22 checks)
│   └── chatbot.ts  # Chatbot widget detection (24 platforms)
├── router/         # Multi-provider AI routing
├── supply/         # Agent supply-chain scan (skills, MCP, packages)
├── score/          # Explainable risk score from scan/supply JSON
├── badge/          # Offline SVG badge and attestation JSON
├── output/         # Formatters (table, JSON, SARIF)
├── cli.ts          # CLI entry point
└── types.ts        # All type definitions
```

## Key Principles

1. **Zero runtime dependencies** — the core MUST work without any npm packages
2. **<5ms for local scans** — defense + PII scanning must be instant
3. **Regex-first** — deterministic checks before any LLM analysis
4. **Node.js 22.0+ built-ins only** — use `util.parseArgs()`, `fetch()`, `node:test`

## Adding a New Defense Vector

1. Add the rule to `DEFENSE_RULES` array in `src/core/defense.ts`
2. Include both English and Chinese regex patterns
3. Set appropriate `minMatches` threshold
4. Add tests in `tests/defense.test.ts`
5. Update the README table

## Adding a New PII Type

1. Add patterns to `PATTERNS` array in `src/core/pii.ts`
2. Add a validator function if needed (like Luhn for credit cards)
3. Add mask logic in `maskValue()`
4. Add tests in `tests/pii.test.ts`
5. Update the README table

## Tests

```bash
npm test                         # Run all tests
npx tsx --test tests/pii.test.ts # Run specific test file
```

Tests use Node.js built-in test runner (`node:test`) — zero test framework dependencies.

## Code Style

- TypeScript strict mode
- No semicolons (consistent with existing code)
- 2-space indentation
- JSDoc on public functions

## Pull Requests

- One feature per PR
- Include tests for new functionality
- Run `npm test` before submitting
- Keep zero-dependency constraint for core modules

## Security Issues

See [SECURITY.md](SECURITY.md) for reporting security vulnerabilities.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
