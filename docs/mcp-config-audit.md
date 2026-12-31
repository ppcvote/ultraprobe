# MCP config audit

`ultraprobe supply --mcp-config` reads the MCP servers already configured in local AI clients and scans what it can **before** you keep trusting those servers. It never starts, installs, or executes a configured command.

A clean report is not proof that a server is safe.

## One command

Discover the known config files for this user and working directory:

```bash
ultraprobe supply --mcp-config
```

Audit one file, or only the project-local configs under a workspace directory:

```bash
ultraprobe supply --mcp-config .cursor/mcp.json
ultraprobe supply --mcp-config ./claude_desktop_config.json -o json
ultraprobe supply --mcp-config --offline --lang zh-TW
ultraprobe supply --mcp-config . --offline
```

`--offline` scans local folders and scripts only. Package entries are listed as skipped. `--max-servers` defaults to 25. Extra servers are listed as skipped. Package downloads run one registry request at a time. A failure on one server does not stop the rest.

Output matches other supply commands: table (default), `-o json`, `-o sarif`, `--lang en` or `--lang zh-TW`. Exit `0` below `--fail-on` (default `high`), `1` at or above it, `2` for a usage or read error.

## Config files

With no path, UltraProbe looks for these documented locations and skips a file that is not on disk:

| Client | File | Source |
|--------|------|--------|
| Claude Desktop, macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` | [MCP local servers](https://modelcontextprotocol.io/docs/2026-07-28/develop/connect-local-servers) |
| Claude Desktop, Windows | `%APPDATA%\Claude\claude_desktop_config.json` | same |
| Claude Desktop, Linux | `~/.config/Claude/claude_desktop_config.json` | same |
| Claude Code, project | `.mcp.json` in the working directory | [Claude Code MCP](https://code.claude.com/docs/en/mcp) |
| Claude Code, user | `~/.claude.json` top-level `mcpServers`. `CLAUDE_CONFIG_DIR` replaces the home directory when set. The current project's local-scope `projects[<cwd>].mcpServers` entries are included because that is where Claude Code stores the default local scope. | same |
| Cursor, project | `.cursor/mcp.json` | [Cursor MCP](https://cursor.com/docs/mcp) |
| Cursor, user | `~/.cursor/mcp.json` | same |
| VS Code, workspace | `.vscode/mcp.json` (`servers` object) | [VS Code MCP configuration](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) |

Claude Desktop, Claude Code, and Cursor entries live under `mcpServers`. Each stdio entry uses `command`, `args`, and optional `env`. Remote entries use `url` (and `headers`). VS Code workspace files use a top-level `servers` object with `type`, `command` or `url`. A Claude Code plugin `.mcp.json` may list those same server objects as top-level keys. JSONC comments are accepted.

## What is scanned

For each server entry:

- `npx`, `bunx`, or `pnpm dlx` with a package spec is resolved to `npm:<name>[@version]` and scanned with the same published-package scanner as `ultraprobe supply npm:<name>`.
- `uvx` or `pipx run` is resolved to `pypi:<name>[==version]` and scanned the same way as `ultraprobe supply pypi:<name>`.
- A local command or argument that points at a folder or script on disk is scanned with the offline path scanner (`ultraprobe supply <path>`).
- Docker or other container commands, and remote `url` servers, are listed as not scanned, with the reason.

The published-package scanner talks only to `registry.npmjs.org`, `pypi.org`, and `files.pythonhosted.org`, checks the registry integrity hash, and extracts the archive safely. See [supply-output.md](./supply-output.md).

A local path that is `/` or a home directory is not walked.

## Hygiene flags

The report names the key and the file. It never prints a secret value.

- Plaintext API keys or tokens in `env`, `headers`, or `args`. `${VAR}`, `${env:VAR}`, and `${input:...}` references are not treated as stored secrets.
- Unpinned package versions: no version, or a floating tag such as `@latest`.
- Broad filesystem roots in args, such as `/`, `C:\`, `~`, or the home directory.

These hygiene findings use `--fail-on` like other supply findings. Unpinned packages are medium. Plaintext secrets and broad roots are high.

## GitHub Action

The composite action accepts `scan-mcp-config`. The default is `false`. When it is `true`, the action runs `ultraprobe supply --mcp-config <workspace> --offline` once to JSON, then renders the table and SARIF from that JSON. A directory path audits only the project-local files under that workspace.

The Action audit reads repo-local configs only:

- `.mcp.json`
- `.cursor/mcp.json`
- `.vscode/mcp.json`

It never reads the runner home directory, Claude Desktop user files, `~/.claude.json`, or `~/.cursor/mcp.json`. `--offline` lists package entries as skipped and still scans local scripts. The report names the key and the file. Secret values never appear in the job log, SARIF, job summary, or sticky comment. The gate is `--fail-on high`. Scanner processes run with `GITHUB_TOKEN` and `GH_TOKEN` unset. See [github-action.md](./github-action.md).

## Limits

- The audit does not connect to a running MCP server and does not read a remote server's source.
- It does not expand every client interpolation form, and it does not open VS Code `inputs` secret storage.
- Discovery without a path uses the current platform, home directory, and working directory.
- Pattern checks can miss a secret that does not look like a key, or a package runner this command does not recognize.

## 繁體中文

`ultraprobe supply --mcp-config` 會讀取本機 AI 用戶端已設定的 MCP 伺服器，能掃的就掃，而且**不會執行**設定裡的指令。

```bash
ultraprobe supply --mcp-config
ultraprobe supply --mcp-config .cursor/mcp.json --offline
```

- 不給路徑時，會找 Claude Desktop、Claude Code、Cursor、VS Code 的官方設定檔位置。
- `npx` / `bunx` / `pnpm dlx` 對到 `npm:` 套件掃描；`uvx` / `pipx run` 對到 `pypi:`。
- 本機資料夾或腳本走離線路徑掃描。Docker 與遠端 URL 只列出原因，不掃描。
- 明文金鑰只報告鍵名與檔案，不印出值。未釘選版本、過寬的 `/` 或家目錄也會標出。
- `--offline` 只掃本機項目。`--max-servers` 預設 25。輸出可用表格、JSON、SARIF，以及 `--lang en` / `zh-TW`。
- GitHub Action 的 `scan-mcp-config` 預設關閉。設成 `true` 時，只稽核儲存庫內的 MCP 設定，不讀 runner 家目錄，並使用 `--offline`。密鑰只寫鍵名與檔案。
