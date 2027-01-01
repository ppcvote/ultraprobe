# Inventory AI components offline

Run `ultraprobe aibom [path]` in a project or point it at a file. The default path is the current directory. It reads local files, skips symbolic links, and never installs packages, runs project code, starts MCP servers or calls a model.

```bash
ultraprobe aibom . --lang en > inventory.md
ultraprobe aibom . -o html --lang zh-TW > inventory.html
ultraprobe aibom . -o json > previous.json
ultraprobe aibom . -o cyclonedx > inventory.cdx.json
ultraprobe aibom . --diff previous.json --lang zh-TW
ultraprobe aibom . --diff inventory.cdx.json -o json > current.json
```

Use `-o`, `--output` or `--format` with `markdown` (default), `html`, `json` or `cyclonedx`. Both tables support `--lang en` and `--lang zh-TW`. Output goes to stdout. Keep snapshots in UTF-8 and use a different filename for each comparison.

## Read the evidence

Each row gives a relative file, a one-based line and a confidence level. The scan includes test and development files. Review the paths before treating an item as a production dependency.

- **Models** come from literal model settings and common factory calls in JavaScript, TypeScript and Python, plus common config files such as `config.json`, `settings.yaml`, `models.toml` and `.env`. Comments and ordinary Markdown mentions do not count. Computed names, aliases and unfamiliar syntax can be missed.
- **SDKs and vector database clients** come from known package names in npm and Python manifests, requirements and npm, pnpm, Yarn, uv and Poetry lockfiles. Ranges and lock pins have separate rows. Imports can identify undeclared packages without a version.
- **MCP servers** come from local MCP JSON or JSONC files including `.mcp.json` and `.vscode/mcp.json`. The report omits commands, arguments, URLs, headers and environment values.
- **Skills, instructions and prompts** include `SKILL.md`, files recognized by `supply --rules`, `*.prompt`, `*.prompt.md` and text templates under `prompts/`. The report lists files without copying prompt bodies.

High confidence means a direct declaration, recognized call or named artifact. Medium covers config matches and prompt filenames. Low covers import-only packages and unfamiliar model identifiers in AI-specific settings. Confidence describes the match. It does not establish runtime use.

A model family can identify its maker. A data destination needs separate evidence such as a known HTTPS endpoint, an explicit `apiProvider` in the same object or a configured MCP URL on a known host. A custom endpoint takes precedence. Other destinations show as `unknown` in JSON and “Unknown” or “看不出來” in tables. The scan observes no traffic.

## Compare snapshots

`--diff` reads a previous UltraProbe aibom JSON or CycloneDX report up to 64 MB. Scan from the same root. Tables show changes. Plain JSON retains the full `items` and `skipped` lists and adds `diff.added`, `diff.removed`, `diff.changedModels` and `diff.previouslySkipped`. Line moves and repeated calls in one file do not count. One unmatched old and new model in the same file form a replacement. Ambiguous changes, version updates and file moves appear as removals and additions. Paths skipped in either scan are excluded from comparison.

CycloneDX 1.7 uses `machine-learning-model`, `library` and `file` components and a separate `services` array for MCP. Look for `ultraprobe:aibom:` properties for evidence, skipped files and the JSON-encoded diff.

Exit status is `0` after a scan, including partial results, and `2` for usage, root or snapshot errors. Check skipped files before sharing. Size limits are 1 MB per ordinary file, 2 MB per MCP config and 8 MB per lockfile. Dependency and build directories such as `node_modules`, `.venv` and `dist` are ignored.
