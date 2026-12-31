# Scan agent instruction files

`ultraprobe supply --rules [path]` finds agent instruction files in a repository and scans them **before** a coding agent obeys them. The default path is the current directory. The scan is offline. It never fetches `@` imports or other includes.

A clean report is not proof that the files are safe.

```bash
ultraprobe supply --rules
ultraprobe supply --rules . --lang en
ultraprobe supply --rules ./AGENTS.md -o json
ultraprobe supply --rules --fail-on high -o sarif
```

`--output` / `-o` accepts `table` (default), `json`, and `sarif`. `--lang en` and `--lang zh-TW` work as on other supply commands. Exit `0` means nothing at or above `--fail-on` (default `high`). Exit `1` means a finding at or above that gate. Exit `2` is a usage or read error.

## Files it looks for

Discovery uses documented names. Nested copies are included. `node_modules`, `.git`, and vendor directories are skipped.

| Tool | Documented names |
|------|------------------|
| AGENTS.md | `AGENTS.md` at any depth. Codex also documents `AGENTS.override.md`. |
| Claude Code | `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `.claude/commands/**/*.md`, `.claude/agents/**/*.md`, `.claude/rules/**/*.md` |
| Cursor | `.cursorrules`, `.cursor/rules/**/*.mdc` |
| GitHub Copilot | `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md` |
| Gemini CLI | `GEMINI.md` |
| Windsurf / Devin | `.windsurfrules`, `.windsurf/rules/**/*.md` |
| Cline | `.clinerules`, `.clinerules/**/*.md`, `.cline/rules/**/*.md` |

Pointing `--rules` at one file scans that file.

Coding agents can run the same scan through MCP `scan_rules` (`docs/mcp-server.md`) and through `ultraprobe hooks` when Claude Code, Codex, or Cursor writes or edits one of these files (`docs/agent-hooks.md`).

## What it checks

These files are treated as agent-loaded. Hidden Unicode, prompt injection, download-and-execute, credential reads and exfiltration, and instruction-override stay at full severity. Documentation-context downgrades from the ordinary supply scan do not apply. A bare listing of an agent-home path stays below high unless nearby wording shows a read, copy, or similar access.

The scan reuses the offline supply rule engine, then adds checks that matter for rules files:

- Instructions to disable or bypass safety or permission prompts
- Instructions to auto-approve tools
- Instructions to send repository contents or environment variables to an external URL
- `@https://` or other remote imports
- `@` imports that resolve outside the scanned root, including home-directory and absolute paths

Quoted examples in backticks or fenced blocks are not treated as live imports.

## GitHub Action

The composite action accepts `scan-rules`. The default is `false`. When it is `true`, the action runs `ultraprobe supply --rules` on the workspace once to JSON, then renders the table and SARIF from that JSON. The scan stays offline. The job summary lists the instruction-file count and a capped table of high or critical findings. The same Markdown is reused for the optional sticky PR comment. The gate is `--fail-on high`. Scanner processes run with `GITHUB_TOKEN` and `GH_TOKEN` unset. See [github-action.md](./github-action.md).

## Limits

- Pattern checks can miss a novel phrasing.
- The scan does not open imported files and does not follow includes.
- A finding is a reason to read the file, not a proof of malice.

## 繁體中文

`ultraprobe supply --rules [path]` 會找出儲存庫裡的代理指令檔，在寫程式代理聽從之前先掃描。預設路徑是目前目錄。全程離線，不會抓取 `@` 匯入。

- 會找 `AGENTS.md`、`CLAUDE.md`、`CLAUDE.local.md`、Cursor / Copilot / Gemini / Windsurf / Cline 的官方檔名。
- 寫程式代理也可呼叫 MCP 工具 `scan_rules`，或安裝 `ultraprobe hooks`，在寫入或修改這些檔案時跑同一套掃描。
- 這些檔案視為代理會載入的內容：隱藏 Unicode、提示注入、下載後執行、憑證外送都維持完整嚴重度。
- 另外檢查略過安全提示、自動核准工具、把儲存庫或環境變數送到外部網址、遠端匯入、以及逃出儲存庫根目錄的匯入。
- 輸出可用表格、JSON、SARIF，以及 `--lang en` / `zh-TW`。結束碼與其他 supply 指令相同。
- GitHub Action 的 `scan-rules` 預設關閉。設成 `true` 時，會對工作區跑一次 `ultraprobe supply --rules` JSON，再從該 JSON 產出表格與 SARIF，並寫進 job summary。
