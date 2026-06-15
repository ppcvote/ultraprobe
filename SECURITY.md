# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in ultraprobe, please report it responsibly.

**DO NOT** open a public GitHub issue for security vulnerabilities.

Instead, email: **security@ultralab.tw**

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

We will acknowledge your report within 48 hours and provide a timeline for a fix.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.x     | ✅        |
| < 2.0   | ❌        |

## Scope

The following are in scope:
- Regex bypass in defense scanning (false negatives)
- PII detection bypass (data that should be caught but isn't)
- SSRF bypass in URL fetching
- Denial of service via crafted input
- Information disclosure through error messages

The following are out of scope:
- Social engineering attacks against maintainers
- Attacks requiring physical access to the server
- Third-party dependencies (there are none)

## Security Design

ultraprobe is designed with security-first principles:
- **Zero runtime dependencies** — no supply chain attack surface
- **No network calls for core scanning** — defense + PII checks are pure local regex
- **SSRF protection** — URL fetcher blocks private IPs and metadata endpoints
- **Input sanitization** — control characters, unicode normalization, XSS prevention
- **No data collection** — we don't phone home, track usage, or store any scanned content
