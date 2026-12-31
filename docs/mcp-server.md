# UltraProbe MCP server

`ultraprobe mcp` is a stdio [Model Context Protocol](https://modelcontextprotocol.io/) server. A coding agent (Claude Code, Codex, Cursor) can call it to check a system prompt, a skill folder, an MCP server folder, or a package folder **before** trusting that content.

This is a scanner. It is not [`ultraprobe guard mcp`](../README.md#runtime-guard), which sits in front of another MCP server and inspects live tool traffic.

The server speaks JSON-RPC 2.0 over stdin/stdout and MCP protocol **2025-06-18** (it also accepts `2025-03-26` and `2024-11-05`). It implements `initialize`, `notifications/initialized`, `tools/list`, `tools/call`, and `ping` with Node.js built-ins only.

**npm:** `npx -y ultraprobe@latest mcp` needs **2.5.0**. Until 2.5.0 is published, build this repository and point the client at `node bin/ultraprobe.mjs mcp`.

## Install from the MCP Registry (pending)

UltraProbe is prepared for the official MCP Registry as `io.github.ppcvote/ultraprobe`, but it is **not listed yet**. After the owner publishes an npm version that contains `mcpName` and then runs the manual registry workflow, clients that read the registry can install the same stdio server (`npx -y ultraprobe mcp`). Until that listing is live, use the Claude Code, Cursor, and Codex commands below.

## Safety

- Read-only. Tools never write, install, import, or execute scanned files.
- Paths are resolved with `realpath` and must stay inside an allowed root. The default root is the process working directory. Override it with `--root`.
- `../`, an absolute path outside the root, and a symlink whose target is outside the root are refused.
- Supply scans reuse the existing file-size limits (1 MB scanned, 8 MB hard cap) and refuse a tree with more than 2,000 files.
- Prompt text is capped at 1 MB.
- `scan_supply` is offline: it never passes `--external`, never runs SkillSpector / mcp-scanner / ATR, and never calls `--explain`.
- `scan_package` is the **only** networked tool. It talks only to `registry.npmjs.org`, `pypi.org`, and `files.pythonhosted.org`. Start the server with `--offline` to disable it.
- Every other tool stays offline.

A clean report is not proof that a prompt, skill, or MCP server is safe.

## Tools

| Tool | Input | Result |
|------|--------|--------|
| `scan_prompt` | `{ "text": "..." }` | The 28-vector prompt defense result (`score`, `grade`, `checks`, `undefended`, `coverage`) |
| `scan_supply` | `{ "path": "..." }` | The same JSON as `ultraprobe supply <path> -o json`, offline |
| `score` | `{ "results": ... }` and/or `{ "path": "..." }` / `{ "paths": ["..."] }` | The same JSON as `ultraprobe score -o json` |
| `scan_package` | `{ "spec": "npm:left-pad" }` or `{ "spec": "pypi:requests==2.31.0" }` | The same JSON as `ultraprobe supply <spec> -o json`. Networked. Omitted when the server is started with `--offline`. |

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

`ultraprobe mcp` 讓 Claude Code、Codex、Cursor 這類寫程式代理，在信任一段系統提示詞、技能資料夾、MCP 資料夾或套件之前，先呼叫 UltraProbe 做離線檢查。

這是掃描伺服器，不是 `ultraprobe guard mcp`（後者是擋在另一個 MCP 伺服器前面的執行期代理）。

- 工具：`scan_prompt`（28 項提示詞防禦）、`scan_supply`（本機路徑的供應鏈掃描 JSON）、`score`（0–100 風險分數）、`scan_package`（向官方 npm / PyPI registry 下載已發佈套件再掃描）。
- 唯讀、不執行被掃內容、不跑外部掃描器、不使用 `--explain`。
- `scan_package` 是唯一會連網的工具。加上 `--offline` 會關閉它。
- 路徑必須落在允許的根目錄內（預設為目前工作目錄，可用 `--root` 覆寫）。`../`、根目錄外的絕對路徑、指到根目錄外的符號連結都會被拒絕。
- `npx -y ultraprobe@latest mcp` 需要 **2.5.0**。在那之前請先建置本儲存庫。
- 官方 MCP Registry 名稱預定為 `io.github.ppcvote/ultraprobe`，**尚未上架**。要等含 `mcpName` 的 npm 版本上線，且擁有者手動跑 registry workflow 之後，才能從 Registry 安裝。

Claude Code：

```bash
claude mcp add ultraprobe -- npx -y ultraprobe@latest mcp
```

Cursor 使用上方的 `.cursor/mcp.json`。Codex 使用 `codex mcp add ultraprobe -- npx -y ultraprobe@latest mcp`，或寫入 `config.toml` 的 `[mcp_servers.ultraprobe]`。
