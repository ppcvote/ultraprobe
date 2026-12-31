# Vendored MCP Registry `server.json` schema

This directory holds a copy of the official MCP Registry `server.json` schema so tests can validate `server.json` offline.

| Field | Value |
|---|---|
| URL | https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json |
| Fetched | 2026-12-31 |
| SHA-256 | `3fba09590c99f61735d234822279f4223fab9e300c0a81e81c91ab62a4114de0` |
| `$id` | `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json` |
| JSON Schema | draft-07 |

CI also fetches the live schema from that URL and validates `server.json` against it. If the official schema changes, update this copy, the SHA-256 above, and `server.json` `$schema` together.
