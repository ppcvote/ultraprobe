# UltraProbe MCP server

`ultraprobe mcp` is a stdio [Model Context Protocol](https://modelcontextprotocol.io/) server. A coding agent (Claude Code, Codex, Cursor) can call it to check a system prompt, a skill folder, an MCP server folder, agent instruction files, GitHub Actions workflow pins, pre-commit configs, Dockerfile supply-chain risks, package-manager config files, MCP client configs, every applicable repo scanner in one pass, a package folder, or the packages a git change adds or bumps **before** trusting that content.

This is a scanner. It is not [`ultraprobe guard mcp`](../README.md#runtime-guard), which sits in front of another MCP server and inspects live tool traffic.

The server speaks JSON-RPC 2.0 over stdin/stdout and MCP protocol **2025-06-18** (it also accepts `2025-03-26` and `2024-11-05`). It implements `initialize`, `notifications/initialized`, `tools/list`, `tools/call`, and `ping` with Node.js built-ins only.

**npm:** `npx -y ultraprobe@latest mcp` needs **2.6.0**. Until the owner pushes the `v2.6.0` tag, npm serves 2.4.0; build this repository and point the client at `node bin/ultraprobe.mjs mcp`.

## Install from the MCP Registry (pending)

UltraProbe is prepared for the official MCP Registry as `io.github.ppcvote/ultraprobe`, but it is **not listed yet**. After the owner publishes an npm version that contains `mcpName` and then runs the manual registry workflow, clients that read the registry can install the same stdio server (`npx -y ultraprobe mcp`). Until that listing is live, use the Claude Code, Cursor, and Codex commands below.

## Safety

- Read-only. Tools never write, install, import, or execute scanned files. An optional `baseline` path is read only; MCP tools never write or update a baseline file.
- Paths are resolved with `realpath` and must stay inside an allowed root. The default root is the process working directory. Override it with `--root`.
- `../`, an absolute path outside the root, and a symlink whose target is outside the root are refused.
- Supply scans reuse the existing file-size limits (1 MB scanned, 8 MB hard cap) and refuse a tree with more than 2,000 files.
- Prompt text is capped at 1 MB.
- `scan_supply` is offline: it never passes `--external`, never runs SkillSpector / mcp-scanner / ATR, and never calls `--explain`.
- `scan_rules` is offline. It uses the same discovery and rule engine as `ultraprobe supply --rules`. The path must stay inside the allowed root. Includes are never fetched.
- `scan_workflows` is offline. It uses the same discovery, pin checks, and workflow hardening checks as `ultraprobe supply --workflows`. The path must stay inside the allowed root. Tags are never resolved. An optional `base` git ref uses the same merge-base rules as `--base`. A `base` value that starts with `-` is refused. `--offline` leaves this tool available.
- `scan_precommit` is offline. It uses the same discovery and checks as `ultraprobe supply --precommit`. The path must stay inside the allowed root. Tags are never resolved. An optional `base` git ref uses the same merge-base rules as `--base`. A `base` value that starts with `-` is refused. `--offline` leaves this tool available.
- `scan_dockerfiles` is offline. It uses the same discovery and checks as `ultraprobe supply --dockerfiles`. The path must stay inside the allowed root. Images are never built or pulled. An optional `base` git ref uses the same merge-base rules as `--base`. A `base` value that starts with `-` is refused. `--offline` leaves this tool available. Secret values are never returned.
- `scan_pkgconfig` is offline. It uses the same discovery and checks as `ultraprobe supply --pkgconfig`. The path must stay inside the allowed root, with the same `realpath` confinement as `scan_workflows`. Registries are never contacted. An optional `base` git ref uses the same merge-base rules as `--base`. A `base` value that starts with `-` is refused. `--offline` leaves this tool available. Secret values are never returned.
- `scan_all` uses the same combined scan as `ultraprobe supply --all`. The path must stay inside the allowed root, with the same `realpath` confinement as `scan_workflows`. It audits only repo-local `.mcp.json`, `.cursor/mcp.json`, and `.vscode/mcp.json`, never a home-directory config. An optional `base` git ref is passed to scanners that support diff mode. `--offline` leaves this tool available and skips the networked `--deps` part.
- `audit_mcp_config` reads a config path inside the allowed root, or one of the documented client config locations in [mcp-config-audit.md](./mcp-config-audit.md). It is offline by default. Package downloads run only when the server was **not** started with `--offline` **and** the caller sets `download_packages` to `true`. The report never includes secret values.
- `scan_package` talks only to `registry.npmjs.org`, `pypi.org`, and `files.pythonhosted.org`. Start the server with `--offline` to disable it. After the download, the scan also runs the offline look-alike name check described in [supply-deps.md](./supply-deps.md).
- `scan_deps` runs the same dependency-diff scan as `ultraprobe supply --deps`. The path must stay inside the allowed root, and the git repository root must stay inside that root too. Relative paths resolve against the process working directory when that directory is inside the allowed root, otherwise against `--root`. An optional `base` git ref is compared at the merge base of `HEAD` and that ref. A `base` value that starts with `-` is refused. The scan uses `--end-of-options` for git refs and falls back to the fetched base commit when a shallow checkout cannot run `git merge-base`. It talks only to the official npm and PyPI registries. Start the server with `--offline` to disable it. The report never includes secret values.
- Every other tool stays offline. `--offline` also keeps `audit_mcp_config` from downloading packages.

A clean report is not proof that a prompt, skill, or MCP server is safe.

## Tools

| Tool | Input | Result |
|------|--------|--------|
| `scan_prompt` | `{ "text": "..." }` | The 28-vector prompt defense result (`score`, `grade`, `checks`, `undefended`, `coverage`) |
| `scan_supply` | `{ "path": "..." }` | The same JSON as `ultraprobe supply <path> -o json`, offline |
| `scan_rules` | `{ "path": "..." }` (path optional, default: the allowed root) | The same JSON as `ultraprobe supply --rules <path> -o json`, offline |
| `scan_workflows` | `{ "path": "..." }` (path optional, default: the allowed root), plus optional `base` | The same JSON as `ultraprobe supply --workflows [path] [--base <git-ref>] -o json`, offline |
| `scan_precommit` | `{ "path": "..." }` (path optional, default: the allowed root), plus optional `base` | The same JSON as `ultraprobe supply --precommit [path] [--base <git-ref>] -o json`, offline |
| `scan_dockerfiles` | `{ "path": "..." }` (path optional, default: the allowed root), plus optional `base` | The same JSON as `ultraprobe supply --dockerfiles [path] [--base <git-ref>] -o json`, offline. Secret values are omitted. |
| `scan_pkgconfig` | `{ "path": "..." }` (path optional, default: the allowed root), plus optional `base` | The same JSON as `ultraprobe supply --pkgconfig [path] [--base <git-ref>] -o json`, offline. Secret values are omitted. |
| `scan_all` | `{ "path": "..." }` (path optional, default: the allowed root), plus optional `base` | The same JSON as `ultraprobe supply --all [path] [--base <git-ref>] -o json`. `--offline` skips the networked `--deps` part. |
| `audit_mcp_config` | `{ "path": "..." }` optional, plus optional `download_packages` and `max_servers` | The same JSON as `ultraprobe supply --mcp-config [path] -o json`. Offline unless `download_packages` is true and the server is not `--offline`. Secret values are omitted. |
| `score` | `{ "results": ... }` and/or `{ "path": "..." }` / `{ "paths": ["..."] }` | The same JSON as `ultraprobe score -o json` |
| `scan_package` | `{ "spec": "npm:left-pad" }` or `{ "spec": "pypi:requests==2.31.0" }` | The same JSON as `ultraprobe supply <spec> -o json`. Networked. Omitted when the server is started with `--offline`. |
| `scan_deps` | `{ "path": "..." }` (path optional, default: the allowed root), plus optional `base` | The same JSON as `ultraprobe supply --deps [path] [--base <git-ref>] -o json`. Networked. Omitted when the server is started with `--offline`. Secret values are omitted. |

Each successful `tools/call` returns a short text summary, the JSON as a second text block, and `structuredContent`. Failures use JSON-RPC errors (unknown method, unknown tool, invalid params) or a tool result with `isError: true` (path refused, oversized input, unreadable file).

## Run locally

```bash
ultraprobe mcp
ultraprobe mcp --root /path/to/project
ultraprobe mcp --offline
```

The process writes only JSON-RPC messages to stdout. Point the client working directory at the project you want to scan, or pass `--root`.

## Claude Code

```bash
claude mcp add ultraprobe -- npx -y ultraprobe@latest mcp
```

To pin the scan root:

```bash
claude mcp add ultraprobe -- npx -y ultraprobe@latest mcp --root /path/to/project
```

## Cursor

`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "ultraprobe": {
      "command": "npx",
      "args": ["-y", "ultraprobe@latest", "mcp"]
    }
  }
}
```

With an explicit root:

```json
{
  "mcpServers": {
    "ultraprobe": {
      "command": "npx",
      "args": ["-y", "ultraprobe@latest", "mcp", "--root", "/path/to/project"]
    }
  }
}
```

## Codex

```bash
codex mcp add ultraprobe -- npx -y ultraprobe@latest mcp
```

Or in `~/.codex/config.toml` (or a trusted project's `.codex/config.toml`):

```toml
[mcp_servers.ultraprobe]
command = "npx"
args = ["-y", "ultraprobe@latest", "mcp"]
```

## 繁體中文

`ultraprobe mcp` 讓 Claude Code、Codex、Cursor 這類寫程式代理，在信任一段系統提示詞、技能資料夾、MCP 資料夾、代理指令檔、pre-commit 設定、Dockerfile、套件管理設定、用戶端 MCP 設定、一次跑完的儲存庫掃描、套件，或這次變更新增／改版的依賴之前，先呼叫 UltraProbe 做檢查。

這是掃描伺服器，不是 `ultraprobe guard mcp`（後者是擋在另一個 MCP 伺服器前面的執行期代理）。

- 工具：`scan_prompt`（28 項提示詞防禦）、`scan_supply`（本機路徑的供應鏈掃描 JSON）、`scan_rules`（與 `ultraprobe supply --rules` 相同的指令檔掃描）、`scan_workflows`（與 `ultraprobe supply --workflows` 相同的工作流程釘選掃描）、`scan_precommit`（與 `ultraprobe supply --precommit` 相同的 pre-commit 設定掃描）、`scan_dockerfiles`（與 `ultraprobe supply --dockerfiles` 相同的 Dockerfile 掃描）、`scan_pkgconfig`（與 `ultraprobe supply --pkgconfig` 相同的套件管理設定掃描）、`audit_mcp_config`（稽核用戶端 MCP 設定，預設離線）、`scan_all`（與 `ultraprobe supply --all` 相同的合併掃描）、`score`（0–100 風險分數）、`scan_package`（向官方 npm / PyPI registry 下載已發佈套件再掃描）、`scan_deps`（與 `ultraprobe supply --deps` 相同的依賴差異掃描）。
- 唯讀、不執行被掃內容、不跑外部掃描器、不使用 `--explain`。
- `scan_rules` 的路徑必須落在允許的根目錄內。`scan_workflows`、`scan_precommit` 與 `scan_dockerfiles` 的路徑也必須落在允許的根目錄內，可選的 `base` 不可用 `-` 開頭，且 `--offline` 時仍可使用。`scan_dockerfiles` 不寫出密鑰值。`scan_pkgconfig` 的路徑限制與 `scan_workflows` 相同，`--offline` 時仍可使用，也不寫出密鑰值。`scan_all` 的路徑限制與 `scan_workflows` 相同，只稽核儲存庫內的 `.mcp.json`、`.cursor/mcp.json`、`.vscode/mcp.json`；`--offline` 時仍可使用，但會略過連網的 `--deps`。`audit_mcp_config` 的路徑必須在根目錄內，或是文件列出的用戶端設定檔位置。報告不寫出密鑰值。
- `audit_mcp_config` 只有在伺服器沒有加 `--offline`、且呼叫端把 `download_packages` 設為 `true` 時，才會下載套件。
- `scan_package` 與 `scan_deps` 會連網。加上 `--offline` 會關閉它們，也會讓 `audit_mcp_config` 不下載套件。
- `scan_deps` 的路徑必須落在允許的根目錄內，git 儲存庫根目錄也必須在該根目錄內。可選的 `base` 不可用 `-` 開頭。報告不寫出密鑰值。
- 路徑必須落在允許的根目錄內（預設為目前工作目錄，可用 `--root` 覆寫）。`../`、根目錄外的絕對路徑、指到根目錄外的符號連結都會被拒絕。
- `npx -y ultraprobe@latest mcp` 需要 **2.6.0**。擁有者推上 `v2.6.0` tag 之前，npm 仍是 2.4.0，請先建置本儲存庫。
- 官方 MCP Registry 名稱預定為 `io.github.ppcvote/ultraprobe`，**尚未上架**。要等含 `mcpName` 的 npm 版本上線，且擁有者手動跑 registry workflow 之後，才能從 Registry 安裝。

Claude Code：

```bash
claude mcp add ultraprobe -- npx -y ultraprobe@latest mcp
```

Cursor 使用上方的 `.cursor/mcp.json`。Codex 使用 `codex mcp add ultraprobe -- npx -y ultraprobe@latest mcp`，或寫入 `config.toml` 的 `[mcp_servers.ultraprobe]`。
